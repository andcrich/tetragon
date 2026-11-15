// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

package java

import (
	"fmt"
	"path"
	"strconv"

	api "github.com/cilium/tetragon/pkg/k8s/apis/cilium.io/v1alpha1"
)

// CompileTrustLSMHooks translates lower-trust operations into ordinary LSM
// hook specs. The returned specs are intentionally not enabled here: callers
// must bind them to the JVM's Java method-scope gate before installation.
func CompileTrustLSMHooks(r api.JavaRestrictions) ([]api.LsmHookSpec, error) {
	if err := validateTrustRestrictions(r); err != nil {
		return nil, err
	}
	if r.DenyExec && r.Action == "TerminateJVM" {
		return nil, fmt.Errorf("Java exec TerminateJVM requires verified signal routing to the originating JVM")
	}
	actions := trustActions(r.Action)
	var hooks []api.LsmHookSpec
	add := func(hook string, args []api.KProbeArg, selector api.KProbeSelector) {
		selector.MatchActions = append([]api.ActionSelector(nil), actions...)
		hooks = append(hooks, api.LsmHookSpec{Hook: hook, Args: args, Selectors: []api.KProbeSelector{selector}})
	}
	for _, rule := range r.Files {
		for _, access := range rule.Access {
			mask := uint64(4)
			if access == "Write" {
				mask = 2
			}
			selector := api.KProbeSelector{MatchArgs: []api.ArgSelector{{Index: 0, Operator: "Equal", Values: []string{rule.Path}}}}
			if rule.Match == "Tree" {
				prefix := rule.Path
				if prefix != "/" {
					prefix += "/"
				}
				if len(prefix) >= 256 {
					return nil, fmt.Errorf("Tree path %q including separator exceeds LSM prefix limit", rule.Path)
				}
				selector.MatchArgs[0].Operator = "Prefix"
				selector.MatchArgs[0].Values = []string{prefix}
				// Tree includes the configured directory itself.
				if rule.Path != "/" {
					self := api.KProbeSelector{MatchArgs: []api.ArgSelector{{Index: 0, Operator: "Equal", Values: []string{rule.Path}}, {Index: 1, Operator: "Mask", Values: []string{strconv.FormatUint(mask, 10)}}}}
					for _, hook := range []string{"file_permission", "file_post_open"} {
						add(hook, []api.KProbeArg{{Index: 0, Type: "file"}, {Index: 1, Type: "int"}}, *self.DeepCopy())
					}
					if access == "Write" {
						for _, hook := range []string{"file_truncate", "path_truncate"} {
							typ := "file"
							if hook == "path_truncate" {
								typ = "path"
							}
							add(hook, []api.KProbeArg{{Index: 0, Type: typ}}, api.KProbeSelector{MatchArgs: []api.ArgSelector{{Index: 0, Operator: "Equal", Values: []string{rule.Path}}}})
						}
					}
				}
			}
			perm := selector.DeepCopy()
			perm.MatchArgs = append(perm.MatchArgs, api.ArgSelector{Index: 1, Operator: "Mask", Values: []string{strconv.FormatUint(mask, 10)}})
			for _, hook := range []string{"file_permission", "file_post_open"} {
				add(hook, []api.KProbeArg{{Index: 0, Type: "file"}, {Index: 1, Type: "int"}}, *perm.DeepCopy())
			}
			if access == "Write" {
				for _, h := range []struct {
					name string
					args []api.KProbeArg
				}{
					{"file_truncate", []api.KProbeArg{{Index: 0, Type: "file"}}},
					{"path_truncate", []api.KProbeArg{{Index: 0, Type: "path"}}},
				} {
					add(h.name, h.args, *selector.DeepCopy())
				}
				// path_mknod covers creation before open(O_CREAT).
				if rule.Path != "/" {
					add("path_mknod", []api.KProbeArg{{Index: 0, Type: "path"}, {Index: 1, Type: "string", Resolve: "d_name.name"}}, api.KProbeSelector{MatchArgs: []api.ArgSelector{{Index: 0, Operator: "Equal", Values: []string{path.Dir(rule.Path)}}, {Index: 1, Operator: "Equal", Values: []string{path.Base(rule.Path)}}}})
				}
				if rule.Match == "Tree" {
					prefix := rule.Path
					if prefix != "/" {
						prefix += "/"
						// A direct child has the configured directory itself as
						// its parent; the prefix only catches deeper parents.
						add("path_mknod", []api.KProbeArg{{Index: 0, Type: "path"}, {Index: 1, Type: "string", Resolve: "d_name.name"}}, api.KProbeSelector{MatchArgs: []api.ArgSelector{{Index: 0, Operator: "Equal", Values: []string{rule.Path}}}})
					}
					add("path_mknod", []api.KProbeArg{{Index: 0, Type: "path"}, {Index: 1, Type: "string", Resolve: "d_name.name"}}, api.KProbeSelector{MatchArgs: []api.ArgSelector{{Index: 0, Operator: "Prefix", Values: []string{prefix}}}})
				}
			}
		}
	}
	if r.DenyNetwork {
		add("socket_connect", nil, api.KProbeSelector{})
	}
	if r.DenyExec {
		add("bprm_check_security", []api.KProbeArg{{Index: 0, Type: "linux_binprm"}}, api.KProbeSelector{})
	}
	return hooks, nil
}

func trustActions(action string) []api.ActionSelector {
	switch action {
	case "LogOnly":
		return []api.ActionSelector{{Action: "Post"}}
	case "TerminateJVM":
		return []api.ActionSelector{{Action: "Sigkill"}, {Action: "Override", ArgError: -13}}
	default:
		return []api.ActionSelector{{Action: "Override", ArgError: -13}}
	}
}
