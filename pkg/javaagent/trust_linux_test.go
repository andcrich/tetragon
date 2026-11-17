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
	if got := unsafe.Sizeof(nativeJDKLayout{}); got != 72 {
		t.Fatalf("native layout value size %d, want 72", got)
	}
	for _, profile := range nativeJDKBinaryProfiles {
		if profile.jvmBuildID == "" || profile.imageBuildID == "" ||
			profile.layout.Version != 1 ||
			profile.layout.StreamStart >= profile.layout.StreamEnd ||
			profile.layout.ParserStream >= 4096 ||
			profile.layout.KlassConstants >= 4096 ||
			profile.layout.ImageFD >= 4096 ||
			profile.layout.ImageIndexSize >= 4096 ||
			profile.layout.ImageFileSize >= 4096 ||
			profile.layout.AttrOffset >= 16 ||
			profile.layout.AttrCompressed >= 16 ||
			profile.layout.AttrUncompressed >= 16 ||
			profile.layout.AttrOffset == profile.layout.AttrCompressed ||
			profile.layout.AttrOffset == profile.layout.AttrUncompressed ||
			profile.layout.AttrCompressed == profile.layout.AttrUncompressed {
			t.Fatalf("invalid JDK native layout for %q", profile.jvmBuildID)
		}
	}
}
