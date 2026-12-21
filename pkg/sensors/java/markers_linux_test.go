// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

//go:build linux

package java

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/cilium/tetragon/pkg/sensors/program"
)

func TestTrustMapsIncludeBothLibcMarkerPrograms(t *testing.T) {
	var markers, scopes []*program.Program
	for implementation := range 2 {
		for _, section := range []string{
			"uprobe/java_class_stage",
			"uprobe/java_class_published",
			"uprobe/java_method_scope",
		} {
			marker := program.Builder("marker.o", "", section,
				fmt.Sprintf("marker_%d_%s", implementation, section), "java_marker")
			markers = append(markers, marker)
			if section == "uprobe/java_method_scope" {
				scopes = append(scopes, marker)
			}
		}
	}
	shared := program.Builder("trust.o", "", "lsm/java_trust",
		"java_trust", "java_trust")
	maps := []*program.Map{
		program.MapBuilderPolicy("jclass_stage", markers...),
		program.MapBuilderPolicy("jclass_identity", markers...),
		program.MapBuilderPolicy("java_scopes", scopes...),
	}
	bindJavaTrustMarkerMaps(maps, markers, []*program.Program{shared})

	for _, marker := range markers {
		require.Same(t, maps[0], marker.PinMap["jclass_stage"])
		require.Same(t, maps[1], marker.PinMap["jclass_identity"])
		if marker.Label == "uprobe/java_method_scope" {
			require.Same(t, maps[2], marker.PinMap["java_scopes"])
		} else {
			require.NotContains(t, marker.PinMap, "java_scopes")
		}
	}
	for _, m := range maps {
		require.Same(t, m, shared.PinMap[m.Name])
	}
}
