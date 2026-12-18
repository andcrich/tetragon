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

func TestPublishAndStageNativeAgentBundle(t *testing.T) {
	sourceDir := t.TempDir()
	bootstrap := filepath.Join(sourceDir, "tetragon-jvmti.so")
	for _, name := range []string{"tetragon-jvmti.so", nativeAgentGlibcName, nativeAgentMuslName} {
		require.NoError(t, os.WriteFile(filepath.Join(sourceDir, name), []byte(name), 0555))
	}
	published := filepath.Join(t.TempDir(), "published")
	require.NoError(t, publishNativeAgent(bootstrap, published))
	for _, name := range []string{"tetragon-jvmti.so", nativeAgentGlibcName, nativeAgentMuslName} {
		data, err := os.ReadFile(filepath.Join(published, name))
		require.NoError(t, err)
		require.Equal(t, name, string(data))
	}
	first, err := os.Stat(filepath.Join(published, nativeAgentMuslName))
	require.NoError(t, err)
	require.NoError(t, publishNativeAgent(bootstrap, published))
	second, err := os.Stat(filepath.Join(published, nativeAgentMuslName))
	require.NoError(t, err)
	require.True(t, os.SameFile(first, second), "republication changed the musl uprobe inode")

	targetTmp := t.TempDir()
	path, cleanup, err := stageNativeAgent(bootstrap, targetTmp)
	require.NoError(t, err)
	require.Equal(t, "tetragon-jvmti.so", filepath.Base(path))
	dir := filepath.Dir(path)
	info, err := os.Stat(dir)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0755), info.Mode().Perm())
	for _, name := range []string{"tetragon-jvmti.so", nativeAgentGlibcName, nativeAgentMuslName} {
		data, err := os.ReadFile(filepath.Join(dir, name))
		require.NoError(t, err)
		require.Equal(t, name, string(data))
	}
	cleanup()
	_, err = os.Stat(dir)
	require.ErrorIs(t, err, os.ErrNotExist)
}

func TestNativeAgentBundleRejectsOneImplementation(t *testing.T) {
	sourceDir := t.TempDir()
	bootstrap := filepath.Join(sourceDir, "tetragon-jvmti.so")
	require.NoError(t, os.WriteFile(bootstrap, []byte("bootstrap"), 0555))
	require.NoError(t, os.WriteFile(filepath.Join(sourceDir, nativeAgentGlibcName), []byte("glibc"), 0555))
	_, err := nativeAgentVariants(bootstrap)
	require.ErrorContains(t, err, "missing a libc implementation")
	require.ErrorContains(t, publishNativeAgent(bootstrap, t.TempDir()), "missing a libc implementation")
}

func TestBuiltBootstrapRejectsMissingImplementations(t *testing.T) {
	source := os.Getenv("TG_TEST_JVM_AGENT")
	if source == "" {
		t.Skip("set TG_TEST_JVM_AGENT to a built bootstrap")
	}
	if !isAgentBundleBootstrap(source) {
		t.Skip("the supplied agent is not a bundle bootstrap")
	}
	data, err := os.ReadFile(source)
	require.NoError(t, err)
	isolated := filepath.Join(t.TempDir(), "tetragon-jvmti.so")
	require.NoError(t, os.WriteFile(isolated, data, 0555))
	_, err = nativeAgentVariants(isolated)
	require.ErrorContains(t, err, "missing a libc implementation")
}
