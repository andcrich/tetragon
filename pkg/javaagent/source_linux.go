// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

//go:build linux

package javaagent

import (
	"archive/zip"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"math"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
)

// openSourceCandidate pins one JVM-reported file URL in the target namespace.
// The URL is a claim. Neither this open nor the visible overlay mount flags
// establish the layer that supplied data to the JVM.
func openSourceCandidate(pid uint32, startTicks uint64, execKtime uint64, sourceURL string) (*os.File, error) {
	if pid == 0 || startTicks == 0 || execKtime == 0 || len(sourceURL) > 4096 {
		return nil, errors.New("incomplete Java source identity")
	}
	u, err := url.Parse(sourceURL)
	if err != nil || u.Scheme != "file" || u.Host != "" || u.Opaque != "" ||
		u.RawQuery != "" || u.Fragment != "" || !filepath.IsAbs(u.Path) ||
		filepath.Clean(u.Path) != u.Path || strings.ContainsRune(u.Path, 0) {
		return nil, errors.New("Java source is not a canonical local file URL")
	}
	if current, err := processStartTicks(int(pid)); err != nil || current != startTicks ||
		processExecKtime(pid) != execKtime {
		return nil, errors.New("Java source process identity changed")
	}
	root := filepath.Join("/proc", strconv.FormatUint(uint64(pid), 10), "root")
	rootFD, err := unix.Open(root, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("open Java source mount root: %w", err)
	}
	defer unix.Close(rootFD)
	fd, err := unix.Openat2(rootFD, u.Path, &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_IN_ROOT | unix.RESOLVE_NO_SYMLINKS,
	})
	if err != nil {
		return nil, fmt.Errorf("open Java source artifact: %w", err)
	}
	file := os.NewFile(uintptr(fd), u.Path)
	defer func() {
		if file != nil {
			_ = file.Close()
		}
	}()
	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil {
		return nil, err
	}
	if stat.Mode&unix.S_IFMT != unix.S_IFREG {
		return nil, errors.New("Java source candidate is not a regular file")
	}
	if current, err := processStartTicks(int(pid)); err != nil || current != startTicks ||
		processExecKtime(pid) != execKtime {
		return nil, errors.New("Java source process identity changed during check")
	}
	result := file
	file = nil
	return result, nil
}

type sourceReadKey struct {
	TGID uint32
	TID  uint32
}

// Exact ABI of java_source_reads in bpf_java_source_role.c.
type sourceReadValue struct {
	FD           int32
	Length       uint32
	Offset       uint64
	Nonce        uint64
	OuterFile    uint64
	BackingInode uint64
	BackingBytes uint64
	Result       int64
	BackingDev   uint32
	Role         uint32
	BackingCalls uint32
	VFSCalls     uint32
	Active       uint32
	Complete     uint32
	Invalid      uint32
	Reserved     uint32
}

const sourceReadChunk = 64 * 1024
const sourceRoleLower = 1

var sourceReadNonce atomic.Uint64

// sourceRoleReaderAt accepts a read only when a kernel probe records the same
// pread on this task, with complete bytes from one actual OverlayFS lower
// backing file. It proves this verifier read, not the JVM's earlier read.
type sourceRoleReaderAt struct {
	file  *os.File
	reads *ebpf.Map
}

func (r sourceRoleReaderAt) ReadAt(dst []byte, off int64) (int, error) {
	if off < 0 || r.file == nil || r.reads == nil {
		return 0, errors.New("invalid Java source verifier read")
	}
	completed := 0
	for completed < len(dst) {
		count := len(dst) - completed
		if count > sourceReadChunk {
			count = sourceReadChunk
		}
		if off > math.MaxInt64-int64(completed) {
			return completed, errors.New("Java source verifier offset overflow")
		}
		n, err := r.readChunk(dst[completed:completed+count], off+int64(completed))
		completed += n
		if err != nil {
			return completed, err
		}
	}
	return completed, nil
}

func (r sourceRoleReaderAt) readChunk(dst []byte, off int64) (int, error) {
	n, role, err := r.readChunkRole(dst, off)
	if err != nil {
		return 0, err
	}
	if role != sourceRoleLower {
		return 0, errors.New("Java source is not on read-only lower backing")
	}
	return n, nil
}

const sourceRoleUpper = 2

// readChunkRole reports the actual OverlayFS data layer for one pinned-file
// read. An unsupported mount or incomplete kernel observation returns error.
func (r sourceRoleReaderAt) readChunkRole(dst []byte, off int64) (int, uint32, error) {
	if len(dst) == 0 || len(dst) > sourceReadChunk || off < 0 ||
		r.file.Fd() > math.MaxInt32 {
		return 0, 0, errors.New("invalid Java source verifier chunk")
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	key := sourceReadKey{TGID: uint32(os.Getpid()), TID: uint32(unix.Gettid())}
	nonce := sourceReadNonce.Add(1)
	if nonce == 0 {
		return 0, 0, errors.New("Java source verifier nonce exhausted")
	}
	value := sourceReadValue{FD: int32(r.file.Fd()), Length: uint32(len(dst)),
		Offset: uint64(off), Nonce: nonce}
	if err := r.reads.Update(&key, &value, ebpf.UpdateNoExist); err != nil {
		return 0, 0, fmt.Errorf("stage Java source read: %w", err)
	}
	n, readErr := unix.Pread(int(r.file.Fd()), dst, off)
	var observed sourceReadValue
	lookupErr := r.reads.Lookup(&key, &observed)
	deleteErr := r.reads.Delete(&key)
	if readErr != nil || lookupErr != nil || deleteErr != nil ||
		observed.Nonce != nonce || observed.Complete != 1 ||
		observed.Invalid != 0 ||
		(observed.Role != sourceRoleLower && observed.Role != sourceRoleUpper) ||
		observed.Result != int64(len(dst)) || n != len(dst) {
		return 0, 0, fmt.Errorf("Java source backing read unproven: read=%v lookup=%v cleanup=%v", readErr, lookupErr, deleteErr)
	}
	return n, observed.Role, nil
}

func pinnedSourceRole(file *os.File, reads *ebpf.Map) (ClassOrigin, error) {
	if file == nil || reads == nil {
		return OriginUnresolved, errors.New("Java source backing inputs unavailable")
	}
	var byteAtZero [1]byte
	_, role, err := (sourceRoleReaderAt{file: file, reads: reads}).readChunkRole(byteAtZero[:], 0)
	if err != nil {
		return OriginUnresolved, err
	}
	switch role {
	case sourceRoleLower:
		return OriginReadOnlyImageData, nil
	case sourceRoleUpper:
		return OriginWritableData, nil
	default:
		return OriginUnresolved, errors.New("Java source backing role unsupported")
	}
}

// sourceArtifactRole checks the backing of the artifact named by this
// initial class definition's JVM source claim. The policy's loader-origin
// profile accepts the claim after its callback digest matches one entry in
// the read-only JAR. This does not attest the later JVM parser bytes.
func sourceArtifactRole(pid uint32, startTicks, execKtime uint64,
	sourceURL, className string, callbackLen uint32, digest [32]byte,
	reads *ebpf.Map) (ClassOrigin, error) {
	if reads == nil {
		return OriginUnresolved, errors.New("Java source role map unavailable")
	}
	file, err := openSourceCandidate(pid, startTicks, execKtime, sourceURL)
	if err != nil {
		return OriginUnresolved, err
	}
	defer file.Close()
	origin, err := pinnedSourceRole(file, reads)
	if err != nil {
		return OriginUnresolved, err
	}
	switch origin {
	case OriginReadOnlyImageData:
		var stat unix.Stat_t
		if err := unix.Fstat(int(file.Fd()), &stat); err != nil {
			return OriginUnresolved, err
		}
		if !archiveClassMatches(sourceRoleReaderAt{file: file, reads: reads},
			stat.Size, className, callbackLen, digest) {
			return OriginUnresolved, errors.New("JVM class callback does not match read-only JAR entry")
		}
		return OriginReadOnlyImageData, nil
	case OriginWritableData:
		return OriginWritableData, nil
	default:
		return OriginUnresolved, errors.New("Java source backing role unsupported")
	}
}

// runtimeModulesRole handles jrt:/ module source claims for the exact pinned
// JDK whose libjvm.so is mapped by this JVM. This profile classifies the
// module artifact's backing, without asserting per-class JIMAGE/CDS bytes.
func runtimeModulesRole(pid uint32, startTicks, execKtime uint64,
	sourceURL string, native *nativeCollector, reads *ebpf.Map) (ClassOrigin, error) {
	u, err := url.Parse(sourceURL)
	if err != nil || u.Scheme != "jrt" || u.Host != "" || u.Opaque != "" ||
		u.RawQuery != "" || u.Fragment != "" || !path.IsAbs(u.Path) ||
		path.Clean(u.Path) != u.Path || strings.ContainsRune(u.Path, 0) {
		return OriginUnresolved, errors.New("Java module source is not canonical jrt URL")
	}
	if native == nil || native.libraries == nil || native.libraries.jvm == nil {
		return OriginUnresolved, errors.New("pinned Java runtime library unavailable")
	}
	jvmPath := native.libraries.jvm.path
	serverDir := filepath.Dir(jvmPath)
	libDir := filepath.Dir(serverDir)
	if filepath.Base(jvmPath) != "libjvm.so" ||
		filepath.Base(serverDir) != "server" ||
		filepath.Base(libDir) != "lib" {
		return OriginUnresolved, errors.New("mapped Java runtime layout unsupported")
	}
	modulesURL := (&url.URL{Scheme: "file", Path: filepath.Join(libDir, "modules")}).String()
	file, err := openSourceCandidate(pid, startTicks, execKtime, modulesURL)
	if err != nil {
		return OriginUnresolved, err
	}
	defer file.Close()
	return pinnedSourceRole(file, reads)
}

// archiveClassMatches compares callback bytes with one canonical class entry
// through the supplied ReaderAt. A matching digest does not itself prove that
// the JVM loaded its bytes from this artifact or that final bytes survived.
func archiveClassMatches(reader io.ReaderAt, size int64, className string, callbackLen uint32, digest [32]byte) bool {
	if reader == nil || callbackLen == 0 || callbackLen > 64*1024*1024 ||
		className == "" || path.IsAbs(className) ||
		path.Clean(className) != className || strings.Contains(className, "\\") ||
		digest == ([32]byte{}) {
		return false
	}
	if size <= 0 || size > 1<<30 {
		return false
	}
	archive, err := zip.NewReader(reader, size)
	if err != nil {
		return false
	}
	want := className + ".class"
	found := false
	matched := false
	for _, entry := range archive.File {
		if entry.Name != want {
			continue
		}
		if found || entry.UncompressedSize64 != uint64(callbackLen) {
			return false
		}
		found = true
		stream, err := entry.Open()
		if err != nil {
			return false
		}
		hash := sha256.New()
		copied, err := io.CopyN(hash, stream, int64(callbackLen))
		var extra [1]byte
		_, end := stream.Read(extra[:])
		_ = stream.Close()
		if err != nil || copied != int64(callbackLen) || end != io.EOF {
			return false
		}
		var actual [32]byte
		copy(actual[:], hash.Sum(nil))
		matched = actual == digest
	}
	return found && matched
}
