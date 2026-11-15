// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

//go:build linux

package javaagent

import (
	"errors"
	"fmt"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// readOnlySourcePath checks one JVM-reported file URL against the target's
// current mount namespace. It is only one part of bounded source admission:
// callers must also validate the exact loader, class publication, and the
// approved startup artifact. It never infers trust from a URL by itself.
func readOnlySourcePath(pid uint32, startTicks uint64, execKtime uint64, sourceURL string) (string, error) {
	if pid == 0 || startTicks == 0 || execKtime == 0 || len(sourceURL) > 4096 {
		return "", errors.New("incomplete Java source identity")
	}
	u, err := url.Parse(sourceURL)
	if err != nil || u.Scheme != "file" || u.Host != "" || u.Opaque != "" ||
		u.RawQuery != "" || u.Fragment != "" || !filepath.IsAbs(u.Path) ||
		filepath.Clean(u.Path) != u.Path || strings.ContainsRune(u.Path, 0) {
		return "", errors.New("Java source is not a canonical local file URL")
	}
	if current, err := processStartTicks(int(pid)); err != nil || current != startTicks ||
		processExecKtime(pid) != execKtime {
		return "", errors.New("Java source process identity changed")
	}
	root := filepath.Join("/proc", strconv.FormatUint(uint64(pid), 10), "root")
	rootFD, err := unix.Open(root, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return "", fmt.Errorf("open Java source mount root: %w", err)
	}
	defer unix.Close(rootFD)
	fd, err := unix.Openat2(rootFD, u.Path, &unix.OpenHow{
		Flags: unix.O_PATH | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_IN_ROOT | unix.RESOLVE_NO_SYMLINKS,
	})
	if err != nil {
		return "", fmt.Errorf("open Java source artifact: %w", err)
	}
	defer unix.Close(fd)
	var stat unix.Stat_t
	var fs unix.Statfs_t
	if err := unix.Fstat(fd, &stat); err != nil {
		return "", err
	}
	if err := unix.Fstatfs(fd, &fs); err != nil {
		return "", err
	}
	if stat.Mode&unix.S_IFMT != unix.S_IFREG || fs.Flags&unix.ST_RDONLY == 0 {
		return "", errors.New("Java source artifact is not a regular file on a read-only mount")
	}
	if current, err := processStartTicks(int(pid)); err != nil || current != startTicks ||
		processExecKtime(pid) != execKtime {
		return "", errors.New("Java source process identity changed during check")
	}
	return u.Path, nil
}
