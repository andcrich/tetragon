// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

//go:build linux

package javaagent

import (
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	telf "github.com/cilium/tetragon/pkg/elf"
)

// TETRAGON_JAVA_PROFILE_FIXTURE points at a real JDK installation. This
// opt-in test verifies all four exact binary identities and required probe
// symbols on the architecture that will run the native source collector.
func TestNativeJDKProfileFixture(t *testing.T) {
	root := os.Getenv("TETRAGON_JAVA_PROFILE_FIXTURE")
	if root == "" {
		t.Skip("set TETRAGON_JAVA_PROFILE_FIXTURE to a verified JDK root")
	}
	open := func(path string) (*mappedJDKLibrary, string) {
		t.Helper()
		file, err := os.Open(filepath.Join(root, path))
		if err != nil {
			t.Fatal(err)
		}
		parsed, err := telf.NewSafeELFFile(file)
		if err != nil {
			_ = file.Close()
			t.Fatal(err)
		}
		id, err := parsed.ParseBuildID()
		if err != nil {
			_ = file.Close()
			t.Fatal(err)
		}
		return &mappedJDKLibrary{file: file}, hex.EncodeToString(id)
	}
	jvm, jvmID := open("lib/server/libjvm.so")
	java, javaID := open("lib/libjava.so")
	zip, zipID := open("lib/libzip.so")
	image, imageID := open("lib/libjimage.so")
	t.Cleanup(func() {
		_ = image.close()
		_ = zip.close()
		_ = java.close()
		_ = jvm.close()
	})
	for _, profile := range nativeJDKBinaryProfiles {
		if profile.jvmBuildID != jvmID {
			continue
		}
		if profile.javaBuildID != javaID || profile.zipBuildID != zipID ||
			profile.imageBuildID != imageID {
			t.Fatalf("JDK sibling identities do not match profile %s", jvmID)
		}
		libs := nativeJDKLibraries{profile: profile, jvm: jvm,
			java: java, zip: zip, image: image}
		if err := libs.validateSymbols(); err != nil {
			t.Fatal(err)
		}
		return
	}
	t.Fatalf("JDK libjvm BuildID %s has no native source profile", jvmID)
}
