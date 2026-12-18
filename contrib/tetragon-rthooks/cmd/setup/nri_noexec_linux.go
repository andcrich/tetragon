// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

//go:build linux

package main

import "golang.org/x/sys/unix"

func javaAgentFilesystemNoexec(path string) (bool, error) {
	var filesystem unix.Statfs_t
	if err := unix.Statfs(path, &filesystem); err != nil {
		return false, err
	}
	return filesystem.Flags&unix.ST_NOEXEC != 0, nil
}
