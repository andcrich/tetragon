// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

//go:build linux

package javaagent

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	telf "github.com/cilium/tetragon/pkg/elf"
	"golang.org/x/sys/unix"
)

const maxJDKMapsBytes = 4 << 20

var errJDKLibraryNotMapped = errors.New("Java library has no executable mapping")

type mappedJDKLibrary struct {
	path    string   // path as mapped inside the JVM's mount namespace
	file    *os.File // pins the mapped inode for build-ID checks and uprobes
	buildID string
}

func (lib *mappedJDKLibrary) close() error {
	if lib == nil || lib.file == nil {
		return nil
	}
	return lib.file.Close()
}

// probePath makes the loader reopen the already pinned inode, not a path in
// the container that could change between BuildID validation and attach.
func (lib *mappedJDKLibrary) probePath() (string, error) {
	if lib == nil || lib.file == nil {
		return "", errors.New("Java library inode is not pinned")
	}
	path := filepath.Join("/proc/self/fd", strconv.FormatUint(uint64(lib.file.Fd()), 10))
	pinned, err := lib.file.Stat()
	if err != nil {
		return "", err
	}
	opened, err := os.Stat(path)
	if err != nil || !os.SameFile(pinned, opened) {
		return "", errors.New("Java library pin changed before probe attach")
	}
	return path, nil
}

type jdkMapping struct {
	addressRange string
	path         string
	inode        uint64
	device       uint64
}

// findMappedJDKLibrary rejects ambiguous or deleted executable mappings. A
// pathname or Java version alone cannot select the binary being executed.
func findMappedJDKLibrary(maps []byte, basename string) (jdkMapping, error) {
	if basename != "libjava.so" && basename != "libzip.so" &&
		basename != "libjimage.so" && basename != "libjvm.so" {
		return jdkMapping{}, fmt.Errorf("unsupported Java native library %q", basename)
	}
	var found jdkMapping
	for _, line := range bytes.Split(maps, []byte{'\n'}) {
		fields := strings.Fields(string(line))
		if len(fields) < 6 || len(fields[1]) != 4 ||
			fields[1][2] != 'x' {
			continue
		}
		path := strings.Join(fields[5:], " ")
		if filepath.Base(path) != basename {
			continue
		}
		if !filepath.IsAbs(path) || filepath.Clean(path) != path ||
			strings.Contains(path, " (deleted)") {
			return jdkMapping{}, fmt.Errorf("Java library %q has an invalid mapped path", basename)
		}
		parts := strings.Split(fields[0], "-")
		deviceParts := strings.Split(fields[3], ":")
		if len(parts) != 2 || len(parts[0]) == 0 || len(parts[1]) == 0 {
			return jdkMapping{}, fmt.Errorf("Java library %q has an invalid map range", basename)
		}
		if len(deviceParts) != 2 {
			return jdkMapping{}, fmt.Errorf("Java library %q has an invalid map device", basename)
		}
		start, startErr := strconv.ParseUint(parts[0], 16, 64)
		end, endErr := strconv.ParseUint(parts[1], 16, 64)
		inode, inodeErr := strconv.ParseUint(fields[4], 10, 64)
		major, majorErr := strconv.ParseUint(deviceParts[0], 16, 32)
		minor, minorErr := strconv.ParseUint(deviceParts[1], 16, 32)
		if startErr != nil || endErr != nil || inodeErr != nil ||
			majorErr != nil || minorErr != nil ||
			start == 0 || end <= start || inode == 0 {
			return jdkMapping{}, fmt.Errorf("Java library %q has invalid map identity", basename)
		}
		if found.addressRange != "" {
			return jdkMapping{}, fmt.Errorf("Java library %q has multiple executable mappings", basename)
		}
		found = jdkMapping{addressRange: fields[0], path: path,
			inode: inode, device: unix.Mkdev(uint32(major), uint32(minor))}
	}
	if found.addressRange == "" {
		return jdkMapping{}, fmt.Errorf("%w: %q", errJDKLibraryNotMapped, basename)
	}
	return found, nil
}

// libjava, libzip and libjimage may be loaded after Agent_OnLoad. Pin their inode from
// the same JDK distribution as the already mapped libjvm before releasing
// startup. A future uprobe fires only if the JVM actually loads that pinned
// inode. If the library is already mapped, require its mapped inode to match.
// This does not infer class provenance from the path or BuildID.
func openJDKSiblingLibrary(pid uint32, startTicks, execKtime uint64,
	jvm *mappedJDKLibrary, basename, expectedBuildID string) (_ *mappedJDKLibrary, err error) {
	if jvm == nil || jvm.file == nil ||
		filepath.Base(jvm.path) != "libjvm.so" ||
		filepath.Base(filepath.Dir(jvm.path)) != "server" ||
		filepath.Base(filepath.Dir(filepath.Dir(jvm.path))) != "lib" ||
		(basename != "libjava.so" && basename != "libzip.so" &&
			basename != "libjimage.so") ||
		expectedBuildID == "" {
		return nil, errors.New("incomplete Java sibling library identity")
	}
	expected, err := hex.DecodeString(expectedBuildID)
	if err != nil || len(expected) == 0 {
		return nil, fmt.Errorf("invalid expected Java library build ID %q", expectedBuildID)
	}
	if err := verifyProcessExecution(pid, startTicks, execKtime); err != nil {
		return nil, err
	}
	proc := filepath.Join("/proc", strconv.FormatUint(uint64(pid), 10))
	path := filepath.Join(filepath.Dir(filepath.Dir(jvm.path)), basename)
	rootFD, err := unix.Open(filepath.Join(proc, "root"),
		unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("open Java process mount root: %w", err)
	}
	defer unix.Close(rootFD)
	fd, err := unix.Openat2(rootFD, path, &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_IN_ROOT | unix.RESOLVE_NO_MAGICLINKS,
	})
	if err != nil {
		return nil, fmt.Errorf("open Java sibling library %q: %w", basename, err)
	}
	file := os.NewFile(uintptr(fd), path)
	defer func() {
		if err != nil {
			_ = file.Close()
		}
	}()
	var stat unix.Stat_t
	if err = unix.Fstat(fd, &stat); err != nil ||
		stat.Mode&unix.S_IFMT != unix.S_IFREG || stat.Ino == 0 {
		return nil, fmt.Errorf("Java sibling library %q is not a regular file", basename)
	}
	mapsFile, err := os.Open(filepath.Join(proc, "maps"))
	if err != nil {
		return nil, fmt.Errorf("open Java process maps: %w", err)
	}
	maps, readErr := io.ReadAll(io.LimitReader(mapsFile, maxJDKMapsBytes+1))
	closeErr := mapsFile.Close()
	if readErr != nil || closeErr != nil || len(maps) > maxJDKMapsBytes {
		return nil, errors.New("Java process maps unavailable or over limit")
	}
	mapping, mapErr := findMappedJDKLibrary(maps, basename)
	if mapErr == nil {
		if mapping.path != path || mapping.inode != stat.Ino ||
			mapping.device != uint64(stat.Dev) {
			return nil, fmt.Errorf("mapped Java library %q differs from pinned sibling", basename)
		}
	} else if !errors.Is(mapErr, errJDKLibraryNotMapped) {
		return nil, mapErr
	}
	elfFile, err := telf.NewSafeELFFile(file)
	if err != nil {
		return nil, fmt.Errorf("parse Java sibling library %q: %w", basename, err)
	}
	actual, err := elfFile.ParseBuildID()
	if err != nil || !bytes.Equal(actual, expected) {
		return nil, fmt.Errorf("Java sibling library %q build ID does not match profile", basename)
	}
	if err := verifyProcessExecution(pid, startTicks, execKtime); err != nil {
		return nil, err
	}
	return &mappedJDKLibrary{path: path, file: file,
		buildID: hex.EncodeToString(actual)}, nil
}

// openMappedJDKLibrary pins the actual mapped inode, checks the file reached
// through this pod's mount root is the same inode, then verifies its exact ELF
// build ID. It must run before START_READY for each newly enrolled JVM. The
// returned FD remains open until every uprobe using it has been detached.
func openMappedJDKLibrary(pid uint32, startTicks, execKtime uint64,
	basename, expectedBuildID string) (_ *mappedJDKLibrary, err error) {
	if pid == 0 || startTicks == 0 || execKtime == 0 ||
		expectedBuildID == "" {
		return nil, errors.New("incomplete Java native library identity")
	}
	expected, err := hex.DecodeString(expectedBuildID)
	if err != nil || len(expected) == 0 {
		return nil, fmt.Errorf("invalid expected Java library build ID %q", expectedBuildID)
	}
	if err := verifyProcessExecution(pid, startTicks, execKtime); err != nil {
		return nil, err
	}
	proc := filepath.Join("/proc", strconv.FormatUint(uint64(pid), 10))
	mapsFile, err := os.Open(filepath.Join(proc, "maps"))
	if err != nil {
		return nil, fmt.Errorf("open Java process maps: %w", err)
	}
	maps, readErr := io.ReadAll(io.LimitReader(mapsFile, maxJDKMapsBytes+1))
	closeErr := mapsFile.Close()
	if readErr != nil || closeErr != nil || len(maps) > maxJDKMapsBytes {
		return nil, errors.New("Java process maps unavailable or over limit")
	}
	mapping, err := findMappedJDKLibrary(maps, basename)
	if err != nil {
		return nil, err
	}
	file, err := os.Open(filepath.Join(proc, "map_files", mapping.addressRange))
	if err != nil {
		return nil, fmt.Errorf("pin mapped Java library %q: %w", basename, err)
	}
	defer func() {
		if err != nil {
			_ = file.Close()
		}
	}()
	var mappedStat unix.Stat_t
	if err = unix.Fstat(int(file.Fd()), &mappedStat); err != nil ||
		mappedStat.Mode&unix.S_IFMT != unix.S_IFREG ||
		mappedStat.Ino != mapping.inode ||
		uint64(mappedStat.Dev) != mapping.device {
		return nil, fmt.Errorf("mapped Java library %q inode changed", basename)
	}
	rootFD, err := unix.Open(filepath.Join(proc, "root"),
		unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("open Java process mount root: %w", err)
	}
	defer unix.Close(rootFD)
	rootFileFD, err := unix.Openat2(rootFD, mapping.path, &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_IN_ROOT | unix.RESOLVE_NO_MAGICLINKS,
	})
	if err != nil {
		return nil, fmt.Errorf("open Java library in target mount: %w", err)
	}
	defer unix.Close(rootFileFD)
	var rootStat unix.Stat_t
	if err = unix.Fstat(rootFileFD, &rootStat); err != nil ||
		rootStat.Dev != mappedStat.Dev || rootStat.Ino != mappedStat.Ino {
		return nil, fmt.Errorf("Java library %q mapped inode differs from target path", basename)
	}
	elfFile, err := telf.NewSafeELFFile(file)
	if err != nil {
		return nil, fmt.Errorf("parse mapped Java library %q: %w", basename, err)
	}
	actual, err := elfFile.ParseBuildID()
	if err != nil || !bytes.Equal(actual, expected) {
		return nil, fmt.Errorf("Java library %q build ID does not match profile", basename)
	}
	if err := verifyProcessExecution(pid, startTicks, execKtime); err != nil {
		return nil, err
	}
	return &mappedJDKLibrary{path: mapping.path, file: file,
		buildID: hex.EncodeToString(actual)}, nil
}

func verifyProcessExecution(pid uint32, startTicks, execKtime uint64) error {
	start, err := processStartTicks(int(pid))
	if err != nil || start != startTicks || processExecKtime(pid) != execKtime {
		return errors.New("Java process identity changed during native probe setup")
	}
	return nil
}
