// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

//go:build linux

package javaagent

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"os"
	"path/filepath"
	"testing"
)

func TestArchiveClassMatchesExactCallbackBytes(t *testing.T) {
	archive := filepath.Join(t.TempDir(), "fixture.jar")
	file, err := os.Create(archive)
	if err != nil {
		t.Fatal(err)
	}
	writer := zip.NewWriter(file)
	entry, err := writer.Create("a/B.class")
	if err != nil {
		t.Fatal(err)
	}
	classBytes := []byte("exact class callback bytes")
	if _, err := entry.Write(classBytes); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	file, err = os.Open(archive)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	stat, err := file.Stat()
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(classBytes)
	if !archiveClassMatches(file, stat.Size(), "a/B", uint32(len(classBytes)), digest) {
		t.Fatal("exact callback bytes rejected")
	}
	for name, check := range map[string]func() bool{
		"wrong class":  func() bool { return archiveClassMatches(file, stat.Size(), "a/C", uint32(len(classBytes)), digest) },
		"wrong length": func() bool { return archiveClassMatches(file, stat.Size(), "a/B", uint32(len(classBytes)+1), digest) },
		"wrong bytes": func() bool {
			return archiveClassMatches(file, stat.Size(), "a/B", uint32(len(classBytes)), sha256.Sum256([]byte("changed")))
		},
		"noncanonical":   func() bool { return archiveClassMatches(file, stat.Size(), "a/../B", uint32(len(classBytes)), digest) },
		"missing digest": func() bool { return archiveClassMatches(file, stat.Size(), "a/B", uint32(len(classBytes)), [32]byte{}) },
	} {
		t.Run(name, func(t *testing.T) {
			if check() {
				t.Fatal("unproven class accepted")
			}
		})
	}
}

func TestArchiveClassMatchesLargeStreamWithoutBPFClassBuffer(t *testing.T) {
	archive := filepath.Join(t.TempDir(), "large.jar")
	file, err := os.Create(archive)
	if err != nil {
		t.Fatal(err)
	}
	writer := zip.NewWriter(file)
	entry, err := writer.Create("a/Large.class")
	if err != nil {
		t.Fatal(err)
	}
	classBytes := bytes.Repeat([]byte("bounded stream"), 16384)
	if _, err := entry.Write(classBytes); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	file, err = os.Open(archive)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	stat, err := file.Stat()
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(classBytes)
	if !archiveClassMatches(file, stat.Size(), "a/Large", uint32(len(classBytes)), digest) {
		t.Fatal("large class stream rejected")
	}
}
