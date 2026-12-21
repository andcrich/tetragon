// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

//go:build linux

package java

import (
	"bytes"
	"context"
	"debug/elf"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	grpctracing "github.com/cilium/tetragon/pkg/grpc/tracing"
	"github.com/cilium/tetragon/pkg/javaagent"
	"github.com/cilium/tetragon/pkg/javaattach"
	api "github.com/cilium/tetragon/pkg/k8s/apis/cilium.io/v1alpha1"
	"github.com/cilium/tetragon/pkg/ktime"
	"github.com/cilium/tetragon/pkg/logger"
	"github.com/cilium/tetragon/pkg/observer"
	"github.com/cilium/tetragon/pkg/option"
	"github.com/cilium/tetragon/pkg/policyfilter"
	"github.com/cilium/tetragon/pkg/sensors"
	"github.com/cilium/tetragon/pkg/sensors/program"
	"github.com/cilium/tetragon/pkg/sensors/tracing"
	"github.com/cilium/tetragon/pkg/tracingpolicy"
)

const (
	sensorName               = "java"
	installedNativeAgentPath = "/usr/lib/tetragon/tetragon-jvmti.so"
	sourceNativeAgentPath    = "pkg/javaattach/agent/tetragon-jvmti.so"
	nativeAgentGlibcName     = "tetragon-jvmti-glibc.so"
	nativeAgentMuslName      = "tetragon-jvmti-musl.so"
	startupAgentDir          = "/var/run/tetragon/java-agent"
	scanInterval             = time.Second
	retryInterval            = 5 * time.Second
)

type policyHandler struct{}
type processIdentity struct {
	pid        int
	startTicks uint64
}

type trustCoverageGap struct {
	since    time.Time
	reported bool
}

type javaSensor struct {
	*sensors.Sensor
	mu              sync.Mutex
	policy          javaagent.Policy
	agentPath       string
	agentEnabled    bool
	executables     map[string]struct{}
	argsContain     []string
	active          map[int]processIdentity
	lastAttempt     map[int]time.Time
	trustGaps       map[processIdentity]trustCoverageGap
	trustTargets    *program.Map
	trustClasses    *program.Map
	trustProof      *program.Map
	sourceReads     *program.Map
	trustStage      *program.Map
	trustIDs        *program.Map
	missingEvidence uint32
	stop            chan struct{}
	done            chan struct{}
}

var (
	serverOnce  sync.Once
	agentServer *javaagent.Server
	serverView  atomic.Pointer[javaagent.Server]
	publishMu   sync.Mutex
	attachedMu  sync.Mutex
	attachedVMs = make(map[processIdentity]int)
)

func init() {
	sensors.RegisterPolicyHandlerAtInit(sensorName, policyHandler{})
}

func ensureServer() *javaagent.Server {
	serverOnce.Do(func() {
		path := optionSocketPath()
		agentServer = javaagent.NewServer(path, func(
			pid, tid uint32,
			ktime, methodID uint64,
			className, methodName, descriptor, policyName, message string,
			tags []string,
		) {
			observer.SubmitEvent(&grpctracing.MsgJavaEvent{
				Pid:        pid,
				Tid:        tid,
				Ktime:      ktime,
				MethodID:   methodID,
				ClassName:  className,
				MethodName: methodName,
				Descriptor: descriptor,
				PolicyName: policyName,
				Message:    message,
				Tags:       tags,
			})
		})
		agentServer.SetClassEventSink(func(event javaagent.ClassEvent) bool {
			when, _ := ktime.Monotonic()
			return observer.SubmitEvent(&grpctracing.MsgJavaClassEvent{
				ClassEvent: event, ObservedKtime: uint64(when),
			})
		})
		serverView.Store(agentServer)
		go func() {
			if err := agentServer.Listen(context.Background()); err != nil {
				logger.GetLogger().Error("Java agent control socket stopped", "error", err)
			}
		}()
	})
	return agentServer
}

// ClassInventory returns the definitions observed by currently attached
// JVMs. It is an internal snapshot source for application-model aggregation,
// not a live-class or verified-provenance API.
func ClassInventory() []javaagent.ClassInventorySnapshot {
	server := serverView.Load()
	if server == nil {
		return nil
	}
	return server.ClassInventory()
}

func optionSocketPath() string {
	// Read the configured value when the server is first needed, after option
	// parsing has completed.
	if option.Config.JavaAgentSocketPath != "" {
		return option.Config.JavaAgentSocketPath
	}
	return filepath.Join(startupAgentDir, "java.sock")
}

// PrepareAgentStartup makes NRI's mount and socket available before any Java
// policy exists. An opted-in JVM with no matching policy can then receive a
// clean skip response instead of failing container creation or Agent_OnLoad.
func PrepareAgentStartup() error {
	path, err := resolveNativeAgentPath(option.Config.JavaAgentPath)
	if err != nil {
		return err
	}
	if err := publishNativeAgent(path, filepath.Dir(optionSocketPath())); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return ensureServer().WaitReady(ctx)
}

func resolveNativeAgentPath(configuredPath string) (string, error) {
	workingDir, _ := os.Getwd()
	return resolveNativeAgentPathFrom(configuredPath, workingDir, installedNativeAgentPath)
}

func resolveNativeAgentPathFrom(configuredPath, workingDir, installedPath string) (string, error) {
	if configuredPath != "" {
		path := configuredPath
		if !filepath.IsAbs(path) {
			path = filepath.Join(workingDir, path)
		}
		path = filepath.Clean(path)
		if _, err := os.Stat(path); err != nil {
			return "", fmt.Errorf("configured JVMTI agent %q unavailable: %w", path, err)
		}
		return path, nil
	}

	if workingDir != "" {
		sourcePath := filepath.Join(workingDir, sourceNativeAgentPath)
		if _, err := os.Stat(sourcePath); err == nil {
			return sourcePath, nil
		}
	}
	if _, err := os.Stat(installedPath); err == nil {
		return installedPath, nil
	}
	return "", fmt.Errorf("JVMTI agent unavailable: checked source path %q and installed path %q", filepath.Join(workingDir, sourceNativeAgentPath), installedPath)
}

// A source tree built with the local Makefile has one agent. Release images
// carry a libc-neutral entry point and both sibling implementations.
func nativeAgentVariants(source string) ([]string, error) {
	bundle := isAgentBundleBootstrap(source)
	if filepath.Base(source) != "tetragon-jvmti.so" && !bundle {
		return nil, nil
	}
	var variants []string
	for _, name := range []string{nativeAgentGlibcName, nativeAgentMuslName} {
		path := filepath.Join(filepath.Dir(source), name)
		if _, err := os.Stat(path); err == nil {
			variants = append(variants, path)
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("inspect JVMTI implementation %q: %w", path, err)
		}
	}
	if len(variants) == 1 || (len(variants) == 0 && bundle) {
		return nil, errors.New("JVMTI bundle is missing a libc implementation")
	}
	return variants, nil
}

func isAgentBundleBootstrap(path string) bool {
	file, err := elf.Open(path)
	if err != nil {
		return false
	}
	defer file.Close()
	symbols, err := file.DynamicSymbols()
	if err != nil {
		return false
	}
	for _, symbol := range symbols {
		if symbol.Name == "tg_java_bundle_version" {
			return true
		}
	}
	return false
}

func publishNativeAgent(source, dir string) error {
	publishMu.Lock()
	defer publishMu.Unlock()
	variants, err := nativeAgentVariants(source)
	if err != nil {
		return err
	}
	// Publish implementations before exposing their bootstrap entry point.
	for _, variant := range variants {
		if err := publishOneNativeAgent(variant, dir, filepath.Base(variant)); err != nil {
			return err
		}
	}
	return publishOneNativeAgent(source, dir, "tetragon-jvmti.so")
}

func publishOneNativeAgent(source, dir, name string) error {
	data, err := os.ReadFile(source)
	if err != nil {
		return fmt.Errorf("read JVMTI startup agent: %w", err)
	}
	if err := os.MkdirAll(dir, 0755); err != nil {
		return fmt.Errorf("create JVMTI startup directory: %w", err)
	}
	destination := filepath.Join(dir, name)
	// Uprobes attach to an inode. Keep it stable when another Java policy
	// publishes the same agent; an unconditional rename would silently leave
	// already loaded provenance probes attached to the old inode.
	if before, err := os.Lstat(destination); err == nil &&
		before.Mode().IsRegular() && before.Mode().Perm() == 0555 {
		current, readErr := os.ReadFile(destination)
		after, statErr := os.Lstat(destination)
		if readErr == nil && statErr == nil && os.SameFile(before, after) &&
			bytes.Equal(current, data) {
			return nil
		}
	}
	f, err := os.CreateTemp(dir, ".tetragon-jvmti-*.so")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(data); err == nil {
		err = f.Chmod(0555)
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), destination)
}

func (policyHandler) PolicyHandler(
	policy tracingpolicy.TracingPolicy,
	filterID policyfilter.PolicyID,
) (sensors.SensorIface, error) {
	if filterID != policyfilter.NoFilterID {
		return nil, errors.New("Java policies do not support policy filtering")
	}
	spec := policy.TpSpec().Java
	if spec == nil {
		return nil, nil
	}
	if err := validatePatches(spec.Patches); err != nil {
		return nil, err
	}
	var trustHooks []api.LsmHookSpec
	var missingEvidence uint32
	if spec.Trust != nil {
		if err := validateTrustRestrictions(spec.Trust.LowerTrust); err != nil {
			return nil, err
		}
		var err error
		trustHooks, err = CompileTrustLSMHooks(spec.Trust.LowerTrust)
		if err != nil {
			return nil, err
		}
		if len(trustHooks) == 0 {
			return nil, errors.New("Java trust requires at least one restricted operation")
		}
		// Native source proof currently has exact x86-64 JDK profiles only.
		// Reject the policy before it can abort startup enrollment for JVMs
		// that also match an otherwise usable method or inventory policy.
		if runtime.GOARCH != "amd64" {
			return nil, fmt.Errorf("Java class-origin trust has no verified native JDK source profiles for %s", runtime.GOARCH)
		}
		missingEvidence, err = missingEvidenceMode(spec.Trust.MissingEvidence)
		if err != nil {
			return nil, err
		}
	}
	executables := make(map[string]struct{})
	if spec.Targets != nil {
		for _, path := range spec.Targets.Executables {
			if !filepath.IsAbs(path) || filepath.Clean(path) != path || strings.ContainsRune(path, '\x00') {
				return nil, fmt.Errorf("Java executable path %q must be absolute and clean", path)
			}
			executables[path] = struct{}{}
		}
		for _, token := range spec.Targets.ProcessArgsContains {
			if token == "" || strings.ContainsRune(token, '\x00') {
				return nil, errors.New("Java processArgsContains entries must be non-empty and contain no NUL")
			}
		}
	}
	if len(spec.Hooks) == 0 && spec.Trust == nil && !spec.Inventory && len(spec.Patches) == 0 {
		return nil, errors.New("Java policy needs inventory, a method hook, trust restrictions, or a patch")
	}
	agentEnabled := spec.Inventory || len(spec.Hooks) != 0 || spec.Trust != nil || len(spec.Patches) != 0
	agentPath := ""
	if agentEnabled {
		shared, err := samePIDNamespace("/proc", option.Config.ProcFS)
		if err != nil {
			return nil, fmt.Errorf("check Java host PID visibility: %w", err)
		}
		if !shared {
			return nil, errors.New("Java JVM discovery requires the host PID namespace")
		}
		agentPath, err = resolveNativeAgentPath(option.Config.JavaAgentPath)
		if err != nil {
			return nil, err
		}
	}
	agentPolicy := javaagent.Policy{
		ID:        uint32(filterID),
		Name:      tracingpolicy.TpLongname(policy),
		Inventory: spec.Inventory,
		Meta:      make(map[uint32]javaagent.HookMetadata),
	}
	// Policy IDs used by the JVMTI agent must be unique even when policy
	// filtering is disabled (NoFilterID is zero). Sensor manager allocates a
	// stable per-policy ID separately from the filter ID; use a local hash for
	// the agent namespace until that ID is exposed to policy handlers.
	agentPolicy.ID = policyID(policy)
	for i, patch := range spec.Patches {
		compiled, err := javaagent.PatchFromPolicy(agentPolicy.ID, uint32(i), patch.Class,
			patch.Match, patch.JavaFeatureVersions, patch.KnownBadSHA256,
			patch.KnownGoodSHA256, patch.ClassFile)
		if err != nil {
			return nil, fmt.Errorf("java.patches[%d]: %w", i, err)
		}
		agentPolicy.Patches = append(agentPolicy.Patches, compiled)
	}
	for i, hook := range spec.Hooks {
		if (hook.Class == "") == (hook.ClassPrefix == "") {
			return nil, fmt.Errorf("java.hooks[%d] requires exactly one of class or classPrefix", i)
		}
		class := hook.Class
		kind := uint8(javaagent.HookClass)
		if class == "" {
			class = hook.ClassPrefix
			kind = javaagent.HookPrefix
		}
		class = strings.ReplaceAll(class, ".", "/")
		methods := make([]javaagent.HookMethod, 0, len(hook.Methods))
		for mi, m := range hook.Methods {
			method := javaagent.HookMethod{Name: m.Name, Descriptor: m.Descriptor}
			if m.Input != nil {
				if hook.Class == "" || m.Name == "" || m.Descriptor == "" {
					return nil, fmt.Errorf("java.hooks[%d].methods[%d] input needs exact class, method and descriptor", i, mi)
				}
				groups := make([]javaagent.InputGroup, 0, len(m.Input.AnyOf))
				for gi, group := range m.Input.AnyOf {
					compiled := javaagent.InputGroup{AllOf: make([]javaagent.InputCondition, 0, len(group.AllOf))}
					for ci, condition := range group.AllOf {
						c, err := javaagent.InputConditionFromPolicy(
							condition.Operator, condition.Number,
							condition.Modulus, condition.Offset,
							condition.Value, condition.ValueHex)
						if err != nil {
							return nil, fmt.Errorf("java.hooks[%d].methods[%d].input.anyOf[%d].allOf[%d]: %w", i, mi, gi, ci, err)
						}
						compiled.AllOf = append(compiled.AllOf, c)
					}
					groups = append(groups, compiled)
				}
				rule, err := javaagent.InputRuleFromPolicy(
					m.Input.Argument, m.Input.Kind, m.Input.Action,
					m.Input.OnUnknown, groups)
				if err != nil {
					return nil, fmt.Errorf("java.hooks[%d].methods[%d].input: %w", i, mi, err)
				}
				if _, err := javaagent.InputArgumentSlot(m.Descriptor,
					rule.Argument, rule.Kind, false); err != nil {
					return nil, fmt.Errorf("java.hooks[%d].methods[%d].input: %w", i, mi, err)
				}
				method.Input = rule
			}
			methods = append(methods, method)
		}
		agentPolicy.Hooks = append(agentPolicy.Hooks, javaagent.Hook{
			PolicyID: agentPolicy.ID,
			HookID:   uint32(i),
			Kind:     kind,
			Class:    class,
			Methods:  methods,
		})
		agentPolicy.Meta[uint32(i)] = javaagent.HookMetadata{
			Message: hook.Message,
			Tags:    append([]string(nil), hook.Tags...),
		}
	}
	if spec.Trust != nil {
		agentPolicy.Hooks = append(agentPolicy.Hooks, javaagent.Hook{
			PolicyID: agentPolicy.ID, HookID: uint32(len(spec.Hooks)),
			Kind: javaagent.HookScopeAll,
		})
	}
	args := []string(nil)
	if spec.Targets != nil {
		args = append(args, spec.Targets.ProcessArgsContains...)
	}
	for executable := range executables {
		agentPolicy.Executables = append(agentPolicy.Executables, executable)
	}
	agentPolicy.ArgsContains = append(agentPolicy.ArgsContains, args...)
	// The agent is supplied by NRI before Java starts. Java policies never
	// activate the legacy _start detour or resolve the JDK with ldd.
	var progs []*program.Program
	var maps []*program.Map
	var markerProgs []*program.Program
	if len(spec.Hooks) != 0 || spec.Trust != nil {
		var err error
		progs, maps, err = javaMarkerPrograms(policy, agentPath)
		if err != nil {
			return nil, err
		}
		markerProgs = append(markerProgs, progs...)
	}
	var lsmDestroy func() error
	var trustTargets, trustClasses, trustProof, trustStage, trustIDs, sourceReads *program.Map
	if spec.Trust != nil {
		roleProgs, roleMap, err := javaSourceRolePrograms(policy)
		if err != nil {
			return nil, fmt.Errorf("Java source backing probes: %w", err)
		}
		progs = append(progs, roleProgs...)
		maps = append(maps, roleMap)
		sourceReads = roleMap
		for _, markerMap := range maps {
			switch markerMap.Name {
			case "jclass_stage":
				trustStage = markerMap
			case "jclass_identity":
				trustIDs = markerMap
			}
		}
		if trustStage == nil || trustIDs == nil {
			return nil, errors.New("Java trust class identity maps are missing")
		}
		lsm, cores, err := tracing.BuildJavaTrustLSMSensor(policy, filterID, trustHooks)
		if err != nil {
			return nil, err
		}
		lsmDestroy = lsm.DestroyHook
		shared := append([]*program.Program(nil), cores...)
		var execCores []*program.Program
		for _, core := range cores {
			if core.Attach == "bprm_check_security" {
				execCores = append(execCores, core)
			}
		}
		if len(execCores) != 0 {
			forkProgs := javaTrustForkPrograms(policy)
			progs = append(progs, forkProgs...)
			shared = append(shared, forkProgs...)
			maps = append(maps, program.MapBuilderPolicy("jtrust_children",
				append(execCores, forkProgs...)...))
		}
		bindJavaTrustMarkerMaps(maps, markerProgs, shared)
		for _, m := range maps {
			switch m.Name {
			case "jclass_stage":
				trustStage = m
			case "jclass_identity":
				trustIDs = m
			}
		}
		trustTargets = program.MapBuilderPolicy("jtrust_targets", shared...)
		trustClasses = program.MapBuilderPolicy("jtrust_classes", shared...)
		trustProof = program.MapBuilderPolicy("jclass_srcproof", shared...)
		maps = append(maps, lsm.Maps...)
		maps = append(maps, trustTargets, trustClasses, trustProof)
		progs = append(progs, lsm.Progs...)
	}
	bpfSensor := &sensors.Sensor{
		Name:        sensorName + ":" + policy.TpName(),
		Policy:      policy.TpName(),
		Namespace:   policy.TpNamespace(),
		Progs:       progs,
		Maps:        maps,
		DestroyHook: lsmDestroy,
	}
	return &javaSensor{
		Sensor:          bpfSensor,
		policy:          agentPolicy,
		agentPath:       agentPath,
		agentEnabled:    agentEnabled,
		executables:     executables,
		argsContain:     args,
		active:          make(map[int]processIdentity),
		lastAttempt:     make(map[int]time.Time),
		trustGaps:       make(map[processIdentity]trustCoverageGap),
		trustTargets:    trustTargets,
		trustClasses:    trustClasses,
		trustProof:      trustProof,
		sourceReads:     sourceReads,
		trustStage:      trustStage,
		trustIDs:        trustIDs,
		missingEvidence: missingEvidence,
	}, nil
}

func samePIDNamespace(procRoot, hostProcRoot string) (bool, error) {
	// hostProcRoot must be the configured host procfs mount. This checks
	// whether Java discovery can address host PIDs; it is not class provenance.
	local, err := os.Readlink(filepath.Join(procRoot, "self", "ns", "pid"))
	if err != nil {
		return false, err
	}
	host, err := os.Readlink(filepath.Join(hostProcRoot, "1", "ns", "pid"))
	if err != nil {
		return false, err
	}
	return local == host, nil
}

func policyID(policy tracingpolicy.TracingPolicy) uint32 {
	// FNV-1a keeps the protocol's u32 policy key stable across daemon restarts.
	h := uint32(2166136261)
	for _, b := range []byte(tracingpolicy.TpLongname(policy)) {
		h ^= uint32(b)
		h *= 16777619
	}
	if h == 0 {
		return 1
	}
	return h
}

func (s *javaSensor) Load(bpfDir string) error {
	s.mu.Lock()
	if s.Loaded {
		s.mu.Unlock()
		return fmt.Errorf("Java sensor %q is already loaded", s.Name)
	}
	if s.Destroyed {
		s.mu.Unlock()
		return fmt.Errorf("Java sensor %q was destroyed", s.Name)
	}
	if s.agentEnabled {
		s.stop = make(chan struct{})
		s.done = make(chan struct{})
		s.lastAttempt = make(map[int]time.Time)
		s.trustGaps = make(map[processIdentity]trustCoverageGap)
	}
	s.mu.Unlock()
	if s.agentEnabled {
		if err := publishNativeAgent(s.agentPath, filepath.Dir(optionSocketPath())); err != nil {
			s.mu.Lock()
			s.stop = nil
			s.done = nil
			s.mu.Unlock()
			return err
		}
	}
	if len(s.Progs) != 0 {
		if err := s.Sensor.Load(bpfDir); err != nil {
			if s.agentEnabled {
				s.mu.Lock()
				s.stop = nil
				s.done = nil
				s.mu.Unlock()
			}
			return fmt.Errorf("load Java startup probes: %w", err)
		}
	}
	if s.trustTargets != nil {
		if s.trustTargets.MapHandle == nil || s.trustClasses == nil ||
			s.trustClasses.MapHandle == nil || s.trustStage == nil ||
			s.trustStage.MapHandle == nil || s.trustIDs == nil ||
			s.trustIDs.MapHandle == nil || s.trustProof == nil ||
			s.trustProof.MapHandle == nil || s.sourceReads == nil ||
			s.sourceReads.MapHandle == nil {
			_ = s.Sensor.Unload(true)
			return errors.New("Java trust maps were not loaded")
		}
		s.policy.Trust = &javaagent.TrustBackend{
			Targets:          s.trustTargets.MapHandle,
			Classes:          s.trustClasses.MapHandle,
			SourceProof:      s.trustProof.MapHandle,
			SourceReads:      s.sourceReads.MapHandle,
			ClassStage:       s.trustStage.MapHandle,
			ClassIDs:         s.trustIDs.MapHandle,
			NativeObjectPath: filepath.Join(option.Config.HubbleLib, "bpf_java_native_source_v61.o"),
			NativeAgentPath:  filepath.Join(filepath.Dir(optionSocketPath()), "tetragon-jvmti.so"),
			MissingEvidence:  s.missingEvidence,
		}
	}
	if !s.agentEnabled {
		s.mu.Lock()
		s.Loaded = true
		s.mu.Unlock()
		return nil
	}
	server := ensureServer()
	readyCtx, cancelReady := context.WithTimeout(context.Background(), 5*time.Second)
	readyErr := server.WaitReady(readyCtx)
	cancelReady()
	if readyErr != nil {
		s.mu.Lock()
		s.stop = nil
		s.done = nil
		s.mu.Unlock()
		if s.Sensor.Loaded {
			_ = s.Sensor.Unload(true)
		}
		return fmt.Errorf("Java agent control socket not ready: %w", readyErr)
	}
	if err := server.SetPolicy(s.policy); err != nil {
		s.mu.Lock()
		s.stop = nil
		s.done = nil
		s.mu.Unlock()
		if s.Sensor.Loaded {
			_ = s.Sensor.Unload(true)
		}
		return err
	}
	s.mu.Lock()
	s.Loaded = true
	s.mu.Unlock()
	if err := s.scan(); err != nil {
		logger.GetLogger().Warn("Java JVM scan failed", "policy", s.Policy, "error", err)
	}
	go s.watch()
	return nil
}

func (s *javaSensor) watch() {
	defer close(s.done)
	ticker := time.NewTicker(scanInterval)
	defer ticker.Stop()
	for {
		select {
		case <-s.stop:
			return
		case <-ticker.C:
			if err := s.scan(); err != nil {
				logger.GetLogger().Warn("Java JVM scan failed", "policy", s.Policy, "error", err)
			}
		}
	}
}

func (s *javaSensor) scan() error {
	candidates, err := matchingProcesses(s.executables, s.argsContain)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.Loaded {
		return nil
	}
	server := ensureServer()
	present := make(map[int]uint64, len(candidates))
	var first error
	for _, target := range candidates {
		present[target.pid] = target.startTicks
		current, ok := s.active[target.pid]
		if ok && current.startTicks == target.startTicks {
			if server.StartupPending(uint32(target.pid), target.startTicks) ||
				(s.policy.Trust == nil && server.HasSession(uint32(target.pid), target.startTicks)) {
				continue
			}
		}
		if ok {
			delete(s.active, target.pid)
			server.RevokeProcess(s.policy.ID, uint32(target.pid), current.startTicks)
			attachedMu.Lock()
			if refs := attachedVMs[current]; refs <= 1 {
				delete(attachedVMs, current)
			} else {
				attachedVMs[current] = refs - 1
			}
			attachedMu.Unlock()
		}
		// A reconnect can restore hooks and patches, but it cannot recreate
		// class-origin evidence from before this Agent instance started.
		// Give a newly starting JVM time to send HelloStartup before reporting
		// a gap. Do not authorize it here: doing so could arm trust late.
		if s.policy.Trust != nil {
			if !server.StartupPending(uint32(target.pid), target.startTicks) {
				s.noteTrustCoverageGap(target, server.HasSession(uint32(target.pid), target.startTicks))
				continue
			}
			delete(s.trustGaps, target)
		}
		// Enroll JVMs that connected through Agent_OnLoad, before considering
		// live Attach. Attaching while Agent_OnLoad waits for policy can block
		// the JVM and load a second copy of the agent.
		if server.StartupPending(uint32(target.pid), target.startTicks) ||
			server.HasSession(uint32(target.pid), target.startTicks) {
			if last, ok := s.lastAttempt[target.pid]; ok && time.Since(last) < retryInterval {
				continue
			}
			s.lastAttempt[target.pid] = time.Now()
			if err := server.AllowProcess(s.policy.ID, uint32(target.pid), target.startTicks); err != nil {
				if first == nil {
					first = fmt.Errorf("apply Java policy to pid %d: %w", target.pid, err)
				}
				continue
			}
			attachedMu.Lock()
			attachedVMs[target]++
			attachedMu.Unlock()
			s.active[target.pid] = target
			delete(s.lastAttempt, target.pid)
			continue
		}
		// A mapped agent may be initializing or reconnecting after the Agent
		// restarted. Reauthorize it and reopen the same per-JVM socket used
		// for live Attach. NRI startup agents use the shared directory mount.
		startupRequested := startupAgentRequested(target.pid)
		if agentMapped(target.pid) {
			if last, ok := s.lastAttempt[target.pid]; ok && time.Since(last) < retryInterval {
				continue
			}
			s.lastAttempt[target.pid] = time.Now()
			if err := server.AllowProcess(s.policy.ID, uint32(target.pid), target.startTicks); err != nil {
				if first == nil {
					first = fmt.Errorf("authorize reconnecting JVM pid %d: %w", target.pid, err)
				}
				continue
			}
			attachedMu.Lock()
			var closeSocket func()
			var reconnectErr error
			if !startupRequested && !server.HasSession(uint32(target.pid), target.startTicks) {
				_, closeSocket, reconnectErr = server.ListenTarget(target.pid, target.startTicks)
			}
			if reconnectErr == nil && !server.HasSession(uint32(target.pid), target.startTicks) {
				deadline := time.Now().Add(3 * time.Second)
				for time.Now().Before(deadline) && !server.HasSession(uint32(target.pid), target.startTicks) {
					time.Sleep(25 * time.Millisecond)
				}
			}
			if closeSocket != nil {
				closeSocket()
			}
			connected := server.HasSession(uint32(target.pid), target.startTicks)
			if connected {
				attachedVMs[target]++
			}
			attachedMu.Unlock()
			if !connected {
				server.RevokeProcess(s.policy.ID, uint32(target.pid), target.startTicks)
				if first == nil {
					first = fmt.Errorf("reconnect JVMTI agent for pid %d: %w", target.pid,
						errors.Join(reconnectErr, errors.New("control session unavailable")))
				}
				continue
			}
			s.active[target.pid] = target
			delete(s.lastAttempt, target.pid)
			logger.GetLogger().Info("Java agent reconnected", "policy", s.Policy, "pid", target.pid)
			continue
		}
		// NRI's startup option can be visible before the JVM maps the agent.
		if startupRequested {
			continue
		}
		if s.policy.Trust != nil {
			continue // trust controls require enrollment before class loading
		}
		if last, ok := s.lastAttempt[target.pid]; ok && time.Since(last) < retryInterval {
			continue
		}
		s.lastAttempt[target.pid] = time.Now()
		if err := server.AllowProcess(s.policy.ID, uint32(target.pid), target.startTicks); err != nil {
			if first == nil {
				first = fmt.Errorf("authorize Java policy for pid %d: %w", target.pid, err)
			}
			continue
		}
		attachedMu.Lock()
		// Another policy may have enrolled this JVM while we waited.
		if server.StartupPending(uint32(target.pid), target.startTicks) ||
			server.HasSession(uint32(target.pid), target.startTicks) ||
			startupAgentRequested(target.pid) || agentMapped(target.pid) {
			attachedMu.Unlock()
			continue
		}
		if err := s.attach(target); err != nil {
			attachedMu.Unlock()
			server.RevokeProcess(s.policy.ID, uint32(target.pid), target.startTicks)
			if first == nil {
				first = fmt.Errorf("attach JVMTI agent to pid %d: %w", target.pid, err)
			}
			continue
		}
		attachedVMs[target]++
		attachedMu.Unlock()
		s.active[target.pid] = target
		delete(s.lastAttempt, target.pid)
		logger.GetLogger().Info("Java agent attached", "policy", s.Policy, "pid", target.pid)
	}
	for pid, target := range s.active {
		if start, ok := present[pid]; ok && start == target.startTicks {
			continue
		}
		current, err := readProcessIdentity(pid)
		if err != nil || current.startTicks != target.startTicks {
			delete(s.active, pid)
			server.RevokeProcess(s.policy.ID, uint32(pid), target.startTicks)
			attachedMu.Lock()
			if refs := attachedVMs[target]; refs <= 1 {
				delete(attachedVMs, target)
			} else {
				attachedVMs[target] = refs - 1
			}
			attachedMu.Unlock()
		}
	}
	for target := range s.trustGaps {
		if start, ok := present[target.pid]; !ok || start != target.startTicks {
			delete(s.trustGaps, target)
		}
	}
	return first
}

// noteTrustCoverageGap is called with s.mu held. A live session without a
// startup handshake confirms the gap immediately; otherwise the grace period
// avoids reporting a JVM that is still entering Agent_OnLoad.
func (s *javaSensor) noteTrustCoverageGap(target processIdentity, confirmed bool) {
	if s.trustGaps == nil {
		s.trustGaps = make(map[processIdentity]trustCoverageGap)
	}
	gap, ok := s.trustGaps[target]
	if !ok {
		gap.since = time.Now()
	}
	if !gap.reported && (confirmed || time.Since(gap.since) >= retryInterval) {
		logger.GetLogger().Warn("Java trust coverage lost; restart JVM with startup injection",
			"policy", s.Policy, "pid", target.pid)
		gap.reported = true
	}
	s.trustGaps[target] = gap
}

// startupAgentRequested catches a JVM before its NRI-injected agent has
// connected. The option belongs to the exec environment, not to the wrapper
// that may have launched the JVM.
func startupAgentRequested(pid int) bool {
	env, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "environ"))
	return err == nil && hasStartupAgentOption(env)
}

func hasStartupAgentOption(env []byte) bool {
	const option = "-agentpath:/run/tetragon-java/tetragon-jvmti.so="
	for _, entry := range bytes.Split(env, []byte{0}) {
		if value, ok := bytes.CutPrefix(entry, []byte("JAVA_TOOL_OPTIONS=")); ok {
			return bytes.Contains(value, []byte(option))
		}
	}
	return false
}

// agentMapped also catches a startup agent that lost its control session.
// Another live Attach would create a second JVMTI agent in that JVM.
func agentMapped(pid int) bool {
	maps, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "maps"))
	return err == nil && hasAgentMapping(maps)
}

func hasAgentMapping(maps []byte) bool {
	for _, line := range bytes.Split(maps, []byte{'\n'}) {
		fields := bytes.Fields(line)
		if len(fields) >= 6 && bytes.IndexByte(fields[1], 'x') >= 0 &&
			bytes.Contains(fields[5], []byte("tetragon-jvmti")) {
			return true
		}
	}
	return false
}

func (s *javaSensor) attach(target processIdentity) error {
	current, err := readProcessIdentity(target.pid)
	if err != nil {
		return err
	}
	if current.startTicks != target.startTicks {
		return errors.New("process exited or PID was reused")
	}
	procRoot := filepath.Join("/proc", strconv.Itoa(target.pid), "root", "tmp")
	path, cleanup, err := stageNativeAgent(s.agentPath, procRoot)
	if err != nil {
		return err
	}
	defer cleanup()
	socketPath, closeSocket, err := ensureServer().ListenTarget(target.pid, target.startTicks)
	if err != nil {
		return err
	}
	defer closeSocket()
	if err := javaattach.LoadNativeAgent(
		target.pid,
		filepath.Join("/tmp", strings.TrimPrefix(path, procRoot+string(os.PathSeparator))),
		socketPath,
	); err != nil {
		return err
	}
	server := ensureServer()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if server.HasSession(uint32(target.pid), target.startTicks) {
			return nil
		}
		time.Sleep(20 * time.Millisecond)
	}
	return errors.New("JVMTI Attach completed without a control session")
}

func stageNativeAgent(source, procRoot string) (string, func(), error) {
	variants, err := nativeAgentVariants(source)
	if err != nil {
		return "", nil, err
	}
	if len(variants) == 0 {
		data, err := os.ReadFile(source)
		if err != nil {
			return "", nil, err
		}
		path, err := stageAgentFile(procRoot, data)
		if err != nil {
			return "", nil, err
		}
		return path, func() { _ = os.Remove(path) }, nil
	}
	dir, err := os.MkdirTemp(procRoot, ".tetragon-jvmti-*")
	if err != nil {
		return "", nil, err
	}
	cleanup := func() { _ = os.RemoveAll(dir) }
	for _, file := range append(variants, source) {
		data, err := os.ReadFile(file)
		if err != nil {
			cleanup()
			return "", nil, err
		}
		name := filepath.Base(file)
		if file == source {
			name = "tetragon-jvmti.so"
		}
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, data, 0555); err != nil {
			cleanup()
			return "", nil, err
		}
		if err := os.Chmod(path, 0555); err != nil {
			cleanup()
			return "", nil, err
		}
	}
	// The JVM may have a non-root UID in its mount namespace.
	if err := os.Chmod(dir, 0755); err != nil {
		cleanup()
		return "", nil, err
	}
	return filepath.Join(dir, "tetragon-jvmti.so"), cleanup, nil
}

// stageAgentFile gives each attachment its own inode. A predictable stale
// path must never be reused as executable code inside the target JVM.
// The returned path stays present until callers have attached any probes to
// this inode and HotSpot has loaded it; callers remove it afterward.
func stageAgentFile(dir string, data []byte) (string, error) {
	f, err := os.CreateTemp(dir, ".tetragon-jvmti-*.so")
	if err != nil {
		return "", err
	}
	path := f.Name()
	_, werr := f.Write(data)
	if werr == nil {
		werr = f.Chmod(0555)
	}
	cerr := f.Close()
	if werr != nil {
		os.Remove(path)
		return "", werr
	}
	if cerr != nil {
		os.Remove(path)
		return "", cerr
	}
	return path, nil
}

func (s *javaSensor) Unload(_ bool) error {
	return s.unload(func(id uint32) error {
		return ensureServer().RemovePolicy(id)
	})
}

func (s *javaSensor) unload(removePolicy func(uint32) error) error {
	var err error
	if s.agentEnabled {
		s.mu.Lock()
		if !s.Loaded {
			s.mu.Unlock()
			return fmt.Errorf("Java sensor %q is not loaded", s.Name)
		}
		close(s.stop)
		done := s.done
		s.mu.Unlock()

		<-done
		err = removePolicy(s.policy.ID)
		// Each policy contributes one reference for every JVM it enrolled.
		// Keep the reference until policy removal completes: another policy
		// enrolling during removal must reuse the already loaded JVM agent.
		s.mu.Lock()
		attachedMu.Lock()
		for _, target := range s.active {
			if refs := attachedVMs[target]; refs <= 1 {
				delete(attachedVMs, target)
			} else {
				attachedVMs[target] = refs - 1
			}
		}
		attachedMu.Unlock()
		clear(s.active)
		clear(s.lastAttempt)
		clear(s.trustGaps)
		s.mu.Unlock()
	} else if !s.Loaded {
		return fmt.Errorf("Java sensor %q is not loaded", s.Name)
	}
	return errors.Join(err, s.Sensor.Unload(true))
}

func (s *javaSensor) Destroy(unpin bool) error {
	s.mu.Lock()
	if s.Destroyed {
		s.mu.Unlock()
		return nil
	}
	s.mu.Unlock()
	var err error
	if s.Loaded {
		err = s.Unload(unpin)
	}
	if s.Sensor.DestroyHook != nil {
		err = errors.Join(err, s.Sensor.DestroyHook())
	}
	s.mu.Lock()
	s.Destroyed = true
	s.mu.Unlock()
	return err
}

func matchingProcesses(
	executables map[string]struct{},
	argsContain []string,
) ([]processIdentity, error) {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil, err
	}
	matches := make([]processIdentity, 0)
	for _, entry := range entries {
		pid, err := strconv.Atoi(entry.Name())
		if err != nil || pid <= 1 {
			continue
		}
		proc := filepath.Join("/proc", entry.Name())
		exe, err := os.Readlink(filepath.Join(proc, "exe"))
		if err != nil {
			continue
		}
		if len(executables) > 0 {
			if _, ok := executables[exe]; !ok {
				continue
			}
		} else {
			maps, e := os.ReadFile(filepath.Join(proc, "maps"))
			if e != nil || !bytes.Contains(maps, []byte("libjvm.so")) {
				continue
			}
		}
		cmd, err := os.ReadFile(filepath.Join(proc, "cmdline"))
		if err != nil || !containsArgs(cmd, argsContain) {
			continue
		}
		ident, err := readProcessIdentity(pid)
		if err == nil {
			matches = append(matches, ident)
		}
	}
	return matches, nil
}

func containsArgs(cmd []byte, required []string) bool {
	for _, token := range required {
		found := false
		for _, arg := range bytes.Split(cmd, []byte{0}) {
			if bytes.Contains(arg, []byte(token)) {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

func readProcessIdentity(pid int) (processIdentity, error) {
	data, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "stat"))
	if err != nil {
		return processIdentity{}, err
	}
	end := bytes.LastIndexByte(data, ')')
	if end < 0 {
		return processIdentity{}, errors.New("malformed proc stat")
	}
	fields := strings.Fields(string(data[end+1:]))
	if len(fields) <= 19 {
		return processIdentity{}, errors.New("proc stat lacks start time")
	}
	ticks, err := strconv.ParseUint(fields[19], 10, 64)
	if err != nil {
		return processIdentity{}, err
	}
	return processIdentity{pid: pid, startTicks: ticks}, nil
}
