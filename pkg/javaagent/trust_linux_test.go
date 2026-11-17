// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

//go:build linux

package javaagent

import (
	"testing"
	"unsafe"
)

func TestNativeSourceProofMapABI(t *testing.T) {
	if got := unsafe.Sizeof(trustClassKey{}); got != 32 {
		t.Fatalf("source proof key size %d, want 32", got)
	}
	if got := unsafe.Sizeof(sourceProofValue{}); got != 72 {
		t.Fatalf("source proof value size %d, want 72", got)
	}
}

func TestNativeJDKLayoutMapABI(t *testing.T) {
	if got := unsafe.Sizeof(nativeJDKLayout{}); got != 44 {
		t.Fatalf("native layout value size %d, want 44", got)
	}
	for _, profile := range nativeJDKBinaryProfiles {
		if profile.jvmBuildID == "" || profile.layout.Version != 1 ||
			profile.layout.StreamStart >= profile.layout.StreamEnd ||
			profile.layout.ParserStream >= 4096 ||
			profile.layout.KlassConstants >= 4096 {
			t.Fatalf("invalid JDK native layout for %q", profile.jvmBuildID)
		}
	}
}
