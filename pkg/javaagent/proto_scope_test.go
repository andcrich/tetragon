// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

package javaagent

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestScopeAllHookCannotCarryNameSelectors(t *testing.T) {
	want := Hook{PolicyID: 9, HookID: 1, Kind: HookScopeAll, Methods: []HookMethod{}}
	payload, err := EncodeHook(want)
	require.NoError(t, err)
	got, err := DecodeHook(payload)
	require.NoError(t, err)
	require.Equal(t, want, got)

	_, err = EncodeHook(Hook{Kind: HookScopeAll, Class: "example/"})
	require.ErrorContains(t, err, "cannot select a name")
	_, err = EncodeHook(Hook{Kind: HookScopeAll, Methods: []HookMethod{{Name: "run"}}})
	require.ErrorContains(t, err, "cannot select a name")

	for _, forged := range []Hook{
		{Kind: HookPrefix, Class: "example/"},
		{Kind: HookPrefix, Methods: []HookMethod{{Name: "run"}}},
	} {
		data, encodeErr := EncodeHook(forged)
		require.NoError(t, encodeErr)
		data[8] = HookScopeAll
		_, err = DecodeHook(data)
		require.ErrorContains(t, err, "cannot select a name")
	}
}
