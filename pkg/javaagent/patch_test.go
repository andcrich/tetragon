// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

package javaagent

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"testing"
)

func TestEncodePatch(t *testing.T) {
	classFile := []byte{0xca, 0xfe, 0xba, 0xbe, 1, 2, 3, 4}
	digest := sha256.Sum256(classFile)
	p, err := PatchFromPolicy(17, 3, "com/example/Handler", "KnownBad",
		[]int32{17, 21}, []string{hex.EncodeToString(sha256.New().Sum(nil))},
		[]string{hex.EncodeToString(digest[:])}, classFile)
	if err != nil {
		t.Fatal(err)
	}
	data, err := EncodePatch(p)
	if err != nil {
		t.Fatal(err)
	}
	if binary.LittleEndian.Uint32(data[:4]) != 17 ||
		binary.LittleEndian.Uint32(data[4:8]) != 3 ||
		data[8] != PatchKnownBad || data[9] != 2 || data[10] != 1 ||
		data[11] != 1 {
		t.Fatalf("incorrect patch header %v", data[:12])
	}
	if string(data[14:33]) != "com/example/Handler" {
		t.Fatalf("incorrect class: %q", data[14:33])
	}
	p.Good = nil
	if _, err := EncodePatch(p); err == nil {
		t.Fatal("accepted patch without known-good digest")
	}
	if len(classFile) != 8 {
		t.Fatal("policy conversion did not copy class bytes")
	}
}
