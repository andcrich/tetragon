// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

//go:build !linux

package main

func javaAgentFilesystemNoexec(string) (bool, error) {
	return false, nil
}
