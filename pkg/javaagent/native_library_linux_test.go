// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

//go:build linux

package javaagent

import (
	"errors"
	"os"
	"testing"

	"golang.org/x/sys/unix"
)

func TestFindMappedJDKLibraryRejectsAmbiguousIdentity(t *testing.T) {
	const good = "7a8aab05b000-7a8aac4a8000 r-xp 00000000 00:63 1386542 /opt/java/openjdk/lib/server/libjvm.so\n"
	mapping, err := findMappedJDKLibrary([]byte(good), "libjvm.so")
	if err != nil || mapping.inode != 1386542 ||
		mapping.device != unix.Mkdev(0, 0x63) ||
		mapping.path != "/opt/java/openjdk/lib/server/libjvm.so" {
		t.Fatalf("valid mapped JVM rejected: mapping=%+v err=%v", mapping, err)
	}
	const image = "7a8aab05b000-7a8aac4a8000 r-xp 00000000 00:63 1386544 /opt/java/openjdk/lib/libjimage.so\n"
	if mapping, err := findMappedJDKLibrary([]byte(image), "libjimage.so"); err != nil || mapping.inode != 1386544 {
		t.Fatalf("valid mapped JIMAGE library rejected: mapping=%+v err=%v", mapping, err)
	}
	for name, maps := range map[string]string{
		"unmapped":       "",
		"not executable": "7a8aab05b000-7a8aac4a8000 r--p 00000000 00:63 1386542 /opt/java/openjdk/lib/server/libjvm.so\n",
		"deleted":        "7a8aab05b000-7a8aac4a8000 r-xp 00000000 00:63 1386542 /opt/java/openjdk/lib/server/libjvm.so (deleted)\n",
		"zero inode":     "7a8aab05b000-7a8aac4a8000 r-xp 00000000 00:63 0 /opt/java/openjdk/lib/server/libjvm.so\n",
		"second image":   good + "7a8aac4a8000-7a8aad4a8000 r-xp 00000000 00:63 1386543 /other/libjvm.so\n",
	} {
		t.Run(name, func(t *testing.T) {
			if mapping, err := findMappedJDKLibrary([]byte(maps), "libjvm.so"); err == nil {
				t.Fatalf("ambiguous library accepted: %+v", mapping)
			}
		})
	}
	if mapping, err := findMappedJDKLibrary([]byte(good), "libcrypto.so"); err == nil {
		t.Fatalf("unlisted library accepted: %+v", mapping)
	}
	if _, err := findMappedJDKLibrary(nil, "libzip.so"); !errors.Is(err, errJDKLibraryNotMapped) {
		t.Fatalf("absent lazy library should be distinguishable: %v", err)
	}
}

func TestPinnedLibraryProbePath(t *testing.T) {
	file, err := os.CreateTemp(t.TempDir(), "libjava-*.so")
	if err != nil {
		t.Fatal(err)
	}
	lib := &mappedJDKLibrary{file: file}
	path, err := lib.probePath()
	if err != nil {
		t.Fatal(err)
	}
	pinned, err := file.Stat()
	if err != nil {
		t.Fatal(err)
	}
	linked, err := os.Stat(path)
	if err != nil || !os.SameFile(pinned, linked) {
		t.Fatalf("probe path did not preserve the pinned inode: %q, %v", path, err)
	}
	if err := lib.close(); err != nil {
		t.Fatal(err)
	}
	if _, err := lib.probePath(); err == nil {
		t.Fatal("closed Java library pin remained attachable")
	}
}
