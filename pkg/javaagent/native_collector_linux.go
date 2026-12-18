// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

//go:build linux

package javaagent

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/tetragon/pkg/bpf"
	"github.com/cilium/tetragon/pkg/logger"
	"golang.org/x/sys/unix"
)

// The native collector is policy and JVM-execution scoped. It is attached
// while Agent_OnLoad waits for START_READY; its owner record is installed
// only after every required hook is present. Missing hooks leave class source
// proof absent, never higher trust.
type nativeCollector struct {
	collection *ebpf.Collection
	links      []link.Link
	libraries  *nativeJDKLibraries
	agent      *os.File
	ownerKey   nativeOwnerKey
	debug      bool
}

type nativeOwnerKey struct {
	TGID      uint32
	Reserved  uint32
	ExecKtime uint64
}

type nativeOwnerValue struct {
	Epoch    uint64
	GCActive uint32
	Invalid  uint32
}

type nativeDebugBudget struct {
	Emitted uint32
	Dropped uint32
}

func (c *nativeCollector) Close() error {
	if c == nil {
		return nil
	}
	if c.debug {
		logger.GetLogger().Info("Java native provenance collector closing",
			"pid", c.ownerKey.TGID, "execKtime", c.ownerKey.ExecKtime)
	}
	if c.collection != nil {
		if c.debug {
			if budget := c.collection.Maps["jnative_debug_budget"]; budget != nil {
				_ = budget.Delete(&c.ownerKey)
			}
		}
		if owners := c.collection.Maps["jnative_owners"]; owners != nil {
			_ = owners.Delete(&c.ownerKey)
		}
	}
	var errs []error
	for i := len(c.links) - 1; i >= 0; i-- {
		errs = append(errs, c.links[i].Close())
	}
	c.links = nil
	if c.collection != nil {
		c.collection.Close()
		c.collection = nil
	}
	if c.agent != nil {
		errs = append(errs, c.agent.Close())
		c.agent = nil
	}
	errs = append(errs, c.libraries.close())
	c.libraries = nil
	return errors.Join(errs...)
}

type nativeUprobe struct {
	program string
	symbol  string
	library *mappedJDKLibrary
	ret     bool
}

// process.h declares execve_map with a one-entry placeholder. The normal
// Tetragon loader expands it to the already pinned map's capacity. Match that
// capacity only after checking every other ABI property; never substitute a
// map with a different key, value, type, or flags.
func alignNativeExecveMap(spec *ebpf.CollectionSpec, actual *ebpf.Map) error {
	if spec == nil || actual == nil || spec.Maps["execve_map"] == nil {
		return errors.New("Java native execution map spec is missing")
	}
	want := spec.Maps["execve_map"]
	info, err := actual.Info()
	if err != nil {
		return err
	}
	if want.Type != info.Type || want.KeySize != info.KeySize ||
		want.ValueSize != info.ValueSize || want.Flags != info.Flags ||
		info.MaxEntries < want.MaxEntries {
		return errors.New("Java native execution map ABI differs from Tetragon")
	}
	want.MaxEntries = info.MaxEntries
	return nil
}

// An operator-provided agent path is not enough to identify the code running
// in this JVM. Require the actual executable mapping to be the pinned inode
// used for the marker uprobes; reject a second or replaced agent mapping.
func verifyMappedNativeAgent(pid uint32, startTicks, execKtime uint64,
	file *os.File) error {
	if file == nil {
		return errors.New("Java native agent inode is missing")
	}
	var stat unix.Stat_t
	if err := unix.Fstat(int(file.Fd()), &stat); err != nil {
		return err
	}
	if err := verifyProcessExecution(pid, startTicks, execKtime); err != nil {
		return err
	}
	path := filepath.Join("/proc", strconv.FormatUint(uint64(pid), 10), "maps")
	maps, err := os.Open(path)
	if err != nil {
		return err
	}
	defer maps.Close()
	reader := bufio.NewReader(io.LimitReader(maps, maxJDKMapsBytes+1))
	found := false
	readBytes := 0
	for {
		line, readErr := reader.ReadString('\n')
		readBytes += len(line)
		if readBytes > maxJDKMapsBytes {
			return errors.New("Java process maps exceed native-agent limit")
		}
		fields := strings.Fields(line)
		if len(fields) >= 6 && filepath.Base(fields[5]) == filepath.Base(file.Name()) {
			if len(fields[1]) != 4 || strings.Contains(line, " (deleted)") {
				return errors.New("Java native agent mapping is unstable")
			}
			if fields[1][2] != 'x' {
				continue
			}
			device := strings.Split(fields[3], ":")
			if len(device) != 2 {
				return errors.New("Java native agent mapping has invalid device")
			}
			major, majorErr := strconv.ParseUint(device[0], 16, 32)
			minor, minorErr := strconv.ParseUint(device[1], 16, 32)
			inode, inodeErr := strconv.ParseUint(fields[4], 10, 64)
			if majorErr != nil || minorErr != nil || inodeErr != nil ||
				unix.Mkdev(uint32(major), uint32(minor)) != uint64(stat.Dev) ||
				inode != stat.Ino {
				return errors.New("Java native agent mapping differs from pinned inode")
			}
			found = true
		}
		if errors.Is(readErr, io.EOF) {
			break
		}
		if readErr != nil {
			return readErr
		}
	}
	if !found {
		return errors.New("verified Java native agent is not mapped in target JVM")
	}
	return verifyProcessExecution(pid, startTicks, execKtime)
}

func nativeUprobes(libs *nativeJDKLibraries, agent *mappedJDKLibrary) []nativeUprobe {
	p := libs.profile
	return []nativeUprobe{
		{"java_native_inflate_enter", p.zipInflate, libs.zip, false},
		{"java_native_inflate_return", p.zipInflate, libs.zip, true},
		{"java_native_get_critical_enter", p.jniGetCritical, libs.jvm, false},
		{"java_native_get_critical_return", p.jniGetCritical, libs.jvm, true},
		{"java_native_release_critical_enter", p.jniReleaseCritical, libs.jvm, false},
		{"java_native_release_critical_return", p.jniReleaseCritical, libs.jvm, true},
		{"java_native_define_enter", p.classDefine, libs.java, false},
		{"java_native_define_return", p.classDefine, libs.java, true},
		{"java_native_get_bytes_enter", p.jniGetBytes, libs.jvm, false},
		{"java_native_get_bytes_return", p.jniGetBytes, libs.jvm, true},
		{"java_native_jvm_define_enter", p.jvmDefine, libs.jvm, false},
		{"java_native_jvm_define_return", p.jvmDefine, libs.jvm, true},
		{"java_native_class_bytes", "tg_java_class_bytes_transition", agent, false},
		{"java_native_transform", "tg_java_transform_transition", agent, false},
		{"java_native_factory_enter", p.factory, libs.jvm, false},
		{"java_native_factory_return", p.factory, libs.jvm, true},
		{"java_native_parser_enter", p.parser, libs.jvm, false},
		{"java_native_parser_return", p.parser, libs.jvm, true},
		{"java_native_dictionary_enter", p.dictionary, libs.jvm, false},
		{"java_native_dictionary_return", p.dictionary, libs.jvm, true},
		{"java_native_raf_enter", p.javaRead, libs.java, false},
		{"java_native_raf_return", p.javaRead, libs.java, true},
		{"java_native_raf_enter", p.fisRead, libs.java, false},
		{"java_native_raf_return", p.fisRead, libs.java, true},
		{"java_native_set_bytes_enter", p.jniSetBytes, libs.jvm, false},
		{"java_native_set_bytes_return", p.jniSetBytes, libs.jvm, true},
		{"java_native_gc", "tg_java_gc_transition", agent, false},
		{"java_image_load_enter", p.imageLoad, libs.jvm, false},
		{"java_image_load_return", p.imageLoad, libs.jvm, true},
		{"java_image_open_enter", p.imageOpen, libs.jvm, false},
		{"java_image_open_return", p.imageOpen, libs.jvm, true},
		{"java_image_resource_enter", p.imageResource, libs.image, false},
		{"java_image_resource_return", p.imageResource, libs.image, true},
		{"java_image_location_enter", p.imageRead, libs.image, false},
		{"java_image_factory_enter", p.factory, libs.jvm, false},
		{"java_image_factory_return", p.factory, libs.jvm, true},
		{"java_image_class_bytes", "tg_java_class_bytes_transition", agent, false},
		{"java_image_transform", "tg_java_transform_transition", agent, false},
		{"java_image_parser_enter", p.parser, libs.jvm, false},
		{"java_image_parser_return", p.parser, libs.jvm, true},
		{"java_image_dictionary_enter", p.dictionaryAdd, libs.jvm, false},
		{"java_image_dictionary_return", p.dictionaryAdd, libs.jvm, true},
	}
}

func (c *nativeCollector) attachProgram(name string,
	attach func(*ebpf.Program) (link.Link, error)) error {
	program := c.collection.Programs[name]
	if program == nil {
		return fmt.Errorf("missing native source program %q", name)
	}
	l, err := attach(program)
	if err != nil {
		return fmt.Errorf("attach native source %q: %w", name, err)
	}
	c.links = append(c.links, l)
	return nil
}

func (c *nativeCollector) attachKernelReads() error {
	for _, hook := range []struct{ program, category, name string }{
		{"java_native_read_enter", "syscalls", "sys_enter_read"},
		{"java_native_read_exit", "syscalls", "sys_exit_read"},
		{"java_image_pread_enter", "syscalls", "sys_enter_pread64"},
		{"java_image_pread_exit", "syscalls", "sys_exit_pread64"},
	} {
		if err := c.attachProgram(hook.program, func(p *ebpf.Program) (link.Link, error) {
			return link.Tracepoint(hook.category, hook.name, p, nil)
		}); err != nil {
			return err
		}
	}
	for _, name := range []string{
		"java_native_vfs_read", "java_native_backing_read",
		"java_image_vfs_read", "java_image_backing_read",
	} {
		if err := c.attachProgram(name, func(p *ebpf.Program) (link.Link, error) {
			return link.AttachTracing(link.TracingOptions{Program: p})
		}); err != nil {
			return err
		}
	}
	return nil
}

func (c *nativeCollector) attachUprobes(pid uint32) error {
	agent := &mappedJDKLibrary{file: c.agent}
	hooks := nativeUprobes(c.libraries, agent)
	if c.debug {
		hooks = append(hooks, nativeUprobe{
			"java_native_copy_observe", c.libraries.profile.jvmArrayCopy,
			c.libraries.jvm, false,
		})
	}
	for _, hook := range hooks {
		path, err := hook.library.probePath()
		if err != nil {
			return err
		}
		executable, err := link.OpenExecutable(path)
		if err != nil {
			return fmt.Errorf("open pinned native probe inode: %w", err)
		}
		if err := c.attachProgram(hook.program, func(p *ebpf.Program) (link.Link, error) {
			opts := &link.UprobeOptions{PID: int(pid)}
			if hook.ret {
				return executable.Uretprobe(hook.symbol, p, opts)
			}
			return executable.Uprobe(hook.symbol, p, opts)
		}); err != nil {
			return err
		}
	}
	return nil
}

// The bootstrap library has no class markers. Pin the implementation whose
// inode is actually mapped by this JVM, and reject ambiguous mappings.
func openVerifiedNativeAgent(pid uint32, startTicks, execKtime uint64,
	bootstrap string) (*os.File, error) {
	paths := []string{bootstrap}
	dir := filepath.Dir(bootstrap)
	glibc := filepath.Join(dir, "tetragon-jvmti-glibc.so")
	musl := filepath.Join(dir, "tetragon-jvmti-musl.so")
	_, glibcErr := os.Stat(glibc)
	_, muslErr := os.Stat(musl)
	if glibcErr == nil || muslErr == nil {
		if glibcErr != nil || muslErr != nil {
			return nil, errors.New("Java native agent bundle is incomplete")
		}
		paths = []string{glibc, musl}
	}
	var selected *os.File
	var lastErr error
	for _, path := range paths {
		file, err := os.Open(path)
		if err == nil {
			var stat os.FileInfo
			stat, err = file.Stat()
			if err == nil && !stat.Mode().IsRegular() {
				err = errors.New("Java native agent inode is not a regular file")
			}
		}
		if err == nil {
			err = requireNativeSymbols(file,
				"tg_java_class_bytes_transition", "tg_java_transform_transition",
				"tg_java_gc_transition")
		}
		if err == nil {
			err = verifyMappedNativeAgent(pid, startTicks, execKtime, file)
		}
		if err != nil {
			lastErr = err
			if file != nil {
				_ = file.Close()
			}
			continue
		}
		if selected != nil {
			_ = selected.Close()
			_ = file.Close()
			return nil, errors.New("multiple Java native agent implementations are mapped")
		}
		selected = file
	}
	if selected == nil {
		return nil, fmt.Errorf("no verified Java native agent implementation: %w", lastErr)
	}
	return selected, nil
}

func startNativeCollector(pid uint32, startTicks, execKtime uint64,
	backend *TrustBackend) (_ *nativeCollector, err error) {
	if backend == nil || backend.SourceProof == nil ||
		backend.NativeObjectPath == "" || backend.NativeAgentPath == "" ||
		pid == 0 || startTicks == 0 || execKtime == 0 {
		return nil, errors.New("incomplete Java native source enrollment")
	}
	if err := verifyProcessExecution(pid, startTicks, execKtime); err != nil {
		return nil, err
	}
	c := &nativeCollector{ownerKey: nativeOwnerKey{TGID: pid, ExecKtime: execKtime}}
	// Opt in only for a bounded diagnostic run. Kernel lines are prefixed
	// "tg-java" in trace_pipe; the BPF owner budget caps them at 8192 per
	// exact JVM execution and never includes class names or source bytes.
	c.debug = os.Getenv("TETRAGON_JAVA_PROVENANCE_DEBUG") == "1"
	if c.debug {
		logger.GetLogger().Info("Java native provenance debugging enabled", "pid", pid, "execKtime", execKtime)
	}
	defer func() {
		if err != nil {
			_ = c.Close()
		}
	}()
	c.libraries, err = openNativeJDKLibraries(pid, startTicks, execKtime)
	if err != nil {
		return nil, err
	}
	c.agent, err = openVerifiedNativeAgent(pid, startTicks, execKtime, backend.NativeAgentPath)
	if err != nil {
		return nil, err
	}
	spec, err := ebpf.LoadCollectionSpec(backend.NativeObjectPath)
	if err != nil {
		return nil, fmt.Errorf("open Java native source object: %w", err)
	}
	if c.debug {
		debugVariable := spec.Variables["JAVA_NATIVE_DEBUG"]
		if debugVariable == nil {
			return nil, errors.New("Java native debug variable is missing")
		}
		if err := debugVariable.Set(uint32(1)); err != nil {
			return nil, fmt.Errorf("enable Java native provenance debugging: %w", err)
		}
	}
	execve, err := ebpf.LoadPinnedMap(filepath.Join(bpf.MapPrefixPath(), "execve_map"), nil)
	if err != nil {
		return nil, fmt.Errorf("open Java execution identity map: %w", err)
	}
	defer execve.Close()
	if err := alignNativeExecveMap(spec, execve); err != nil {
		return nil, err
	}
	opts := ebpf.CollectionOptions{MapReplacements: map[string]*ebpf.Map{
		"execve_map": execve, "jclass_srcproof": backend.SourceProof,
	}}
	// The backing-file fexit may reside in OverlayFS module BTF. A missing
	// module target rejects this exact source profile before JVM release.
	if extra, extraErr := btf.LoadKernelModuleSpec("overlay"); extraErr == nil {
		opts.Programs.ExtraRelocationTargets = []*btf.Spec{extra}
	}
	c.collection, err = ebpf.NewCollectionWithOptions(spec, opts)
	if err != nil {
		return nil, fmt.Errorf("load Java native source programs: %w", err)
	}
	if c.debug {
		budget := c.collection.Maps["jnative_debug_budget"]
		if budget == nil {
			return nil, errors.New("Java native debug budget map is missing")
		}
		zero := nativeDebugBudget{}
		if err := budget.Update(&c.ownerKey, &zero, ebpf.UpdateNoExist); err != nil {
			return nil, fmt.Errorf("initialize Java native debug budget: %w", err)
		}
	}
	if err = c.attachKernelReads(); err != nil {
		return nil, err
	}
	if err = c.attachUprobes(pid); err != nil {
		return nil, err
	}
	if err = verifyProcessExecution(pid, startTicks, execKtime); err != nil {
		return nil, err
	}
	layout := c.collection.Maps["jnative_layouts"]
	owners := c.collection.Maps["jnative_owners"]
	if layout == nil || owners == nil {
		return nil, errors.New("Java native source owner maps are missing")
	}
	if err = layout.Update(&c.ownerKey, &c.libraries.profile.layout,
		ebpf.UpdateNoExist); err != nil {
		return nil, fmt.Errorf("stage exact Java native layout: %w", err)
	}
	if err = owners.Update(&c.ownerKey, &nativeOwnerValue{Epoch: 1},
		ebpf.UpdateNoExist); err != nil {
		return nil, fmt.Errorf("arm exact Java native source owner: %w", err)
	}
	return c, nil
}
