// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

package java

import (
	"testing"

	api "github.com/cilium/tetragon/pkg/k8s/apis/cilium.io/v1alpha1"
)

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
