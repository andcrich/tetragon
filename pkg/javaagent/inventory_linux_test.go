// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

//go:build linux

package javaagent

import (
	"encoding/binary"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestClassInventoryKeepsLoaderIdentityAndEvidenceStatus(t *testing.T) {
	s := NewServer("/unused", nil)
	c := &session{
		pid: 47, startTicks: 100, execKtime: 200,
		jvmVersion: "21.0.9", startup: true,
		classes: make(map[uint64]classDefinition),
	}
	for _, item := range []struct {
		loader, generation uint64
		length             uint32
	}{
		{loader: 8, generation: 11, length: 700},
		{loader: 9, generation: 12, length: 129 * 1024},
	} {
		data := make([]byte, 72) // 60 fixed bytes, 9-byte name, padding
		binary.LittleEndian.PutUint64(data[0:8], item.loader)
		binary.LittleEndian.PutUint64(data[8:16], item.generation)
		binary.LittleEndian.PutUint32(data[16:20], item.length)
		binary.LittleEndian.PutUint16(data[20:22], 9)
		binary.LittleEndian.PutUint16(data[22:24], ClassLoadInitial)
		binary.LittleEndian.PutUint16(data[58:60], 65)
		data[24] = byte(item.loader)
		copy(data[60:], "pkg/Thing")
		require.NoError(t, c.classDef(data))
	}
	s.mu.Lock()
	s.sessions[c] = struct{}{}
	s.mu.Unlock()

	got := s.ClassInventory()
	require.Len(t, got, 1)
	require.Equal(t, "21.0.9", got[0].JVMVersion)
	require.True(t, got[0].StartupCapture)
	require.Len(t, got[0].Classes, 2)
	require.Equal(t, "pkg/Thing", got[0].Classes[0].Name)
	require.Equal(t, "pkg/Thing", got[0].Classes[1].Name)
	require.Equal(t, uint64(8), got[0].Classes[0].LoaderID)
	require.Equal(t, uint64(9), got[0].Classes[1].LoaderID)
	require.Equal(t, uint16(65), got[0].Classes[0].ClassFileMajor)
	require.True(t, got[0].Classes[0].DigestAvailable)
	require.False(t, got[0].Classes[1].DigestAvailable)
	require.False(t, got[0].Classes[0].Published)
	require.Zero(t, got[0].Classes[0].SourceKind)
}
