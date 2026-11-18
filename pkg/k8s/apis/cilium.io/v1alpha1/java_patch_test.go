// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

package v1alpha1

import "testing"

func TestJavaPatchDeepCopy(t *testing.T) {
	original := &JavaPatch{
		Class: "com/example/Handler",
		JavaFeatureVersions: []int32{17, 21},
		KnownBadSHA256: []string{"bad"},
		KnownGoodSHA256: []string{"good"},
		ClassFile: []byte{0xca, 0xfe},
	}
	copy := original.DeepCopy()
	copy.JavaFeatureVersions[0] = 8
	copy.KnownBadSHA256[0] = "changed"
	copy.KnownGoodSHA256[0] = "changed"
	copy.ClassFile[0] = 0
	if original.JavaFeatureVersions[0] != 17 ||
		original.KnownBadSHA256[0] != "bad" ||
		original.KnownGoodSHA256[0] != "good" ||
		original.ClassFile[0] != 0xca {
		t.Fatal("deep copy shares patch policy slices")
	}
}
