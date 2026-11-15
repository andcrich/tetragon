// SPDX-License-Identifier: Apache-2.0

package java

import (
	"testing"

	api "github.com/cilium/tetragon/pkg/k8s/apis/cilium.io/v1alpha1"
)

func TestCompileTrustLSMHooks(t *testing.T) {
	hooks, err := CompileTrustLSMHooks(api.JavaRestrictions{
		Action:      "Deny",
		Files:       []api.JavaFileRule{{Path: "/secrets", Match: "Tree", Access: []string{"Read", "Write"}}},
		DenyNetwork: true, DenyExec: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	counts := map[string]int{}
	for _, h := range hooks {
		counts[h.Hook]++
		if len(h.Selectors) != 1 || len(h.Selectors[0].MatchActions) != 1 {
			t.Fatalf("hook %s has unexpected selector/actions: %+v", h.Hook, h.Selectors)
		}
	}
	for _, name := range []string{"file_permission", "file_post_open", "file_truncate", "path_truncate", "path_mknod", "socket_connect", "bprm_check_security"} {
		if counts[name] == 0 {
			t.Errorf("missing %s hook", name)
		}
	}
	if counts["file_permission"] < 3 {
		t.Errorf("expected read, write, and tree-self permission selectors, got %d", counts["file_permission"])
	}
	// A path_mknod under the configured directory has the directory itself
	// as its parent. A Prefix("/secrets/") alone misses this direct child.
	var directChild bool
	for _, hook := range hooks {
		if hook.Hook != "path_mknod" {
			continue
		}
		for _, arg := range hook.Selectors[0].MatchArgs {
			if arg.Index == 0 && arg.Operator == "Equal" &&
				len(arg.Values) == 1 && arg.Values[0] == "/secrets" {
				directChild = true
			}
		}
	}
	if !directChild {
		t.Error("tree rule misses direct child creation")
	}
}

func TestCompileTrustLSMHooksRejectsInvalidPolicy(t *testing.T) {
	for _, policy := range []api.JavaRestrictions{
		{Action: "Nope", DenyExec: true},
		{Action: "TerminateJVM", DenyExec: true},
		{Files: []api.JavaFileRule{{Path: "relative", Match: "Exact", Access: []string{"Read"}}}},
		{Files: []api.JavaFileRule{{Path: "/x", Match: "Tree", Access: []string{"Read", "Read"}}}},
	} {
		if hooks, err := CompileTrustLSMHooks(policy); err == nil || hooks != nil {
			t.Errorf("policy %+v: got hooks=%v err=%v, want error and nil hooks", policy, hooks, err)
		}
	}
}

func TestTrustActions(t *testing.T) {
	if got := trustActions("LogOnly"); len(got) != 1 || got[0].Action != "Post" {
		t.Fatalf("LogOnly actions: %+v", got)
	}
	if got := trustActions("Deny"); len(got) != 1 || got[0].Action != "Override" {
		t.Fatalf("Deny actions: %+v", got)
	}
	if got := trustActions("TerminateJVM"); len(got) != 2 || got[0].Action != "Sigkill" || got[1].Action != "Override" {
		t.Fatalf("TerminateJVM actions: %+v", got)
	}
}
