// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

//go:build linux

package java

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestPublishNativeAgentKeepsInodeForIdenticalBytes(t *testing.T) {
	dir := t.TempDir()
	source := filepath.Join(dir, "source.so")
	destinationDir := filepath.Join(dir, "published")
	destination := filepath.Join(destinationDir, "tetragon-jvmti.so")
	require.NoError(t, os.WriteFile(source, []byte("first agent"), 0600))
	require.NoError(t, publishNativeAgent(source, destinationDir))
	first, err := os.Lstat(destination)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0555), first.Mode().Perm())

	require.NoError(t, publishNativeAgent(source, destinationDir))
	second, err := os.Lstat(destination)
	require.NoError(t, err)
	require.True(t, os.SameFile(first, second), "repeated publication changed the uprobe inode")

	require.NoError(t, os.WriteFile(source, []byte("updated agent"), 0600))
	require.NoError(t, publishNativeAgent(source, destinationDir))
	third, err := os.Lstat(destination)
	require.NoError(t, err)
	require.False(t, os.SameFile(second, third))
	content, err := os.ReadFile(destination)
	require.NoError(t, err)
	require.Equal(t, []byte("updated agent"), content)
}
