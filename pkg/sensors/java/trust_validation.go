// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

package java

import (
	"fmt"
	"path"
	"strings"

	api "github.com/cilium/tetragon/pkg/k8s/apis/cilium.io/v1alpha1"
)

// validateTrustRestrictions checks the policy before any future provenance
// backend attempts to load it. This validation does not enable enforcement.
func validateTrustRestrictions(r api.JavaRestrictions) error {
	switch r.Action {
	case "", "LogOnly", "Deny", "TerminateJVM":
	default:
		return fmt.Errorf("Java lower-trust action %q is unsupported", r.Action)
	}
	if len(r.Files) > 64 {
		return fmt.Errorf("Java lower-trust policy has more than 64 file rules")
	}
	for i, rule := range r.Files {
		if !strings.HasPrefix(rule.Path, "/") ||
			path.Clean(rule.Path) != rule.Path ||
			strings.ContainsRune(rule.Path, '\x00') {
			return fmt.Errorf("Java lower-trust files[%d].path must be absolute and canonical", i)
		}
		if rule.Match != "Exact" && rule.Match != "Tree" {
			return fmt.Errorf("Java lower-trust files[%d].match must be Exact or Tree", i)
		}
		if len(rule.Access) == 0 || len(rule.Access) > 2 {
			return fmt.Errorf("Java lower-trust files[%d].access requires Read, Write or both", i)
		}
		read, write := false, false
		for _, access := range rule.Access {
			switch access {
			case "Read":
				if read {
					return fmt.Errorf("Java lower-trust files[%d].access repeats Read", i)
				}
				read = true
			case "Write":
				if write {
					return fmt.Errorf("Java lower-trust files[%d].access repeats Write", i)
				}
				write = true
			default:
				return fmt.Errorf("Java lower-trust files[%d].access %q is unsupported", i, access)
			}
		}
	}
	return nil
}

func validateTrustedArtifacts(artifacts []api.JavaTrustedArtifact) error {
	if len(artifacts) > 32 {
		return fmt.Errorf("Java trust has more than 32 trusted artifacts")
	}
	seen := make(map[string]struct{}, len(artifacts))
	for i, artifact := range artifacts {
		if !strings.HasPrefix(artifact.Path, "/") ||
			path.Clean(artifact.Path) != artifact.Path ||
			strings.ContainsRune(artifact.Path, '\x00') ||
			len("file:")+len(artifact.Path) > 4096 {
			return fmt.Errorf("Java trustedArtifacts[%d].path must be absolute and canonical", i)
		}
		if _, exists := seen[artifact.Path]; exists {
			return fmt.Errorf("Java trustedArtifacts[%d].path is duplicated", i)
		}
		seen[artifact.Path] = struct{}{}
	}
	return nil
}
