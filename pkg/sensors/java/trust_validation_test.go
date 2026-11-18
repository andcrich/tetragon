// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

package java

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/cilium/tetragon/pkg/javaagent"
	api "github.com/cilium/tetragon/pkg/k8s/apis/cilium.io/v1alpha1"
)

func TestMissingEvidenceMode(t *testing.T) {
	for _, tc := range []struct {
		policy string
		mode   uint32
	}{
		{"", javaagent.MissingEvidenceRestrict},
		{"Restrict", javaagent.MissingEvidenceRestrict},
		{"Ignore", javaagent.MissingEvidenceIgnore},
	} {
		mode, err := missingEvidenceMode(tc.policy)
		if err != nil || mode != tc.mode {
			t.Fatalf("missingEvidence %q: mode=%d err=%v", tc.policy, mode, err)
		}
	}
	if _, err := missingEvidenceMode("AllowAsTrusted"); err == nil {
		t.Fatal("unsupported missing-evidence behavior accepted")
	}
}

func TestValidatePatches(t *testing.T) {
	replacement := testPatchClassFile("com/example/Handler", 65)
	digest := sha256.Sum256(replacement)
	good := hex.EncodeToString(digest[:])
	patch := api.JavaPatch{Class: "com/example/Handler", Match: "NotKnownGood", JavaFeatureVersions: []int32{21}, KnownGoodSHA256: []string{good}, ClassFile: replacement}
	if err := validatePatches([]api.JavaPatch{patch}); err != nil {
		t.Fatalf("valid patch rejected: %v", err)
	}
	for name, mutate := range map[string]func(*api.JavaPatch){
		"empty versions":           func(p *api.JavaPatch) { p.JavaFeatureVersions = nil },
		"bad version":              func(p *api.JavaPatch) { p.JavaFeatureVersions = []int32{0} },
		"missing match":            func(p *api.JavaPatch) { p.Match = "" },
		"unknown match":            func(p *api.JavaPatch) { p.Match = "Any" },
		"dotted class":             func(p *api.JavaPatch) { p.Class = "com.example.Handler" },
		"empty class segment":      func(p *api.JavaPatch) { p.Class = "com//Handler" },
		"array class":              func(p *api.JavaPatch) { p.Class = "[Lcom/Handler;" },
		"semicolon class":          func(p *api.JavaPatch) { p.Class = "com/Handler;" },
		"NUL class":                func(p *api.JavaPatch) { p.Class = "com/Hand\x00ler" },
		"leading slash":            func(p *api.JavaPatch) { p.Class = "/com/Handler" },
		"trailing slash":           func(p *api.JavaPatch) { p.Class = "com/Handler/" },
		"uppercase digest":         func(p *api.JavaPatch) { p.KnownGoodSHA256 = []string{strings.ToUpper(good)} },
		"wrong replacement digest": func(p *api.JavaPatch) { p.KnownGoodSHA256 = []string{strings.Repeat("a", 64)} },
		"wrong class identity":     func(p *api.JavaPatch) { p.Class = "com/example/Other" },
		"major too new":            func(p *api.JavaPatch) { p.JavaFeatureVersions = []int32{17} },
		"truncated class":          func(p *api.JavaPatch) { p.ClassFile = p.ClassFile[:12] },
	} {
		t.Run(name, func(t *testing.T) {
			candidate := patch
			mutate(&candidate)
			if err := validatePatches([]api.JavaPatch{candidate}); err == nil {
				t.Fatal("invalid patch accepted")
			}
		})
	}
	overlap := patch
	overlap.Match = "KnownBad"
	overlap.KnownBadSHA256 = []string{good}
	if err := validatePatches([]api.JavaPatch{overlap}); err == nil {
		t.Fatal("overlapping digest accepted")
	}
	knownBad := patch
	knownBad.Match = "KnownBad"
	knownBad.KnownBadSHA256 = []string{strings.Repeat("a", 64)}
	if err := validatePatches([]api.JavaPatch{knownBad}); err != nil {
		t.Fatalf("valid KnownBad patch rejected: %v", err)
	}
	knownBad.KnownBadSHA256 = nil
	if err := validatePatches([]api.JavaPatch{knownBad}); err == nil {
		t.Fatal("KnownBad without bad digest accepted")
	}
	missingGood := patch
	missingGood.KnownGoodSHA256 = nil
	if err := validatePatches([]api.JavaPatch{missingGood}); err == nil {
		t.Fatal("NotKnownGood without good digest accepted")
	}
	forbiddenBad := patch
	forbiddenBad.KnownBadSHA256 = []string{strings.Repeat("a", 64)}
	if err := validatePatches([]api.JavaPatch{forbiddenBad}); err == nil {
		t.Fatal("NotKnownGood with bad digest accepted")
	}
	duplicate := patch
	if err := validatePatches([]api.JavaPatch{patch, duplicate}); err == nil {
		t.Fatal("overlapping class and feature version accepted")
	}
}

func testPatchClassFile(name string, major uint16) []byte {
	data := []byte{0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 0, 0, 5}
	binary.BigEndian.PutUint16(data[6:8], major)
	addUTF8 := func(s string) {
		data = append(data, 1, byte(len(s)>>8), byte(len(s)))
		data = append(data, s...)
	}
	addUTF8(name)
	data = append(data, 7, 0, 1)
	addUTF8("java/lang/Object")
	data = append(data, 7, 0, 3)
	data = append(data, 0, 0x21, 0, 2, 0, 4)
	data = append(data, make([]byte, 8)...)
	return data
}

func TestValidateTrustRestrictions(t *testing.T) {
	base := api.JavaRestrictions{Action: "Deny", Files: []api.JavaFileRule{{
		Path: "/var/app/view.jsp", Match: "Exact", Access: []string{"Write"},
	}}, DenyNetwork: true, DenyExec: true}
	if err := validateTrustRestrictions(base); err != nil {
		t.Fatalf("valid restriction rejected: %v", err)
	}
	for name, change := range map[string]func(*api.JavaRestrictions){
		"action":             func(r *api.JavaRestrictions) { r.Action = "Ignore" },
		"too many files":     func(r *api.JavaRestrictions) { r.Files = make([]api.JavaFileRule, 65) },
		"relative path":      func(r *api.JavaRestrictions) { r.Files[0].Path = "view.jsp" },
		"unclean path":       func(r *api.JavaRestrictions) { r.Files[0].Path = "/var/../view.jsp" },
		"NUL path":           func(r *api.JavaRestrictions) { r.Files[0].Path = "/var/a\x00b" },
		"match":              func(r *api.JavaRestrictions) { r.Files[0].Match = "Prefix" },
		"missing access":     func(r *api.JavaRestrictions) { r.Files[0].Access = nil },
		"duplicate access":   func(r *api.JavaRestrictions) { r.Files[0].Access = []string{"Write", "Write"} },
		"unsupported access": func(r *api.JavaRestrictions) { r.Files[0].Access = []string{"Execute"} },
	} {
		t.Run(name, func(t *testing.T) {
			r := base
			r.Files = append([]api.JavaFileRule(nil), base.Files...)
			r.Files[0].Access = append([]string(nil), base.Files[0].Access...)
			change(&r)
			if err := validateTrustRestrictions(r); err == nil {
				t.Fatal("invalid restriction accepted")
			}
		})
	}
}
