// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

//go:build linux

package javaagent

import (
	"encoding/binary"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestClassEventsPreserveDefinitionAndUnverifiedUpdates(t *testing.T) {
	s := NewServer("/unused", nil)
	var events []ClassEvent
	s.SetClassEventSink(func(event ClassEvent) bool {
		events = append(events, event)
		return true
	})
	s.policies[7] = Policy{ID: 7, Name: "inventory", Inventory: true}
	s.policies[8] = Policy{ID: 8, Name: "method-only"}
	s.authorized[47] = map[uint32]uint64{7: 100, 8: 100}
	c := &session{
		server: s, pid: 47, startTicks: 100, execKtime: 200,
		jvmVersion: "21.0.9",
		startup:    true, classes: make(map[uint64]classDefinition),
		applied: map[uint32]bool{7: true, 8: true},
	}
	definition := make([]byte, 72)
	binary.LittleEndian.PutUint64(definition[0:8], 9)
	binary.LittleEndian.PutUint64(definition[8:16], 11)
	binary.LittleEndian.PutUint32(definition[16:20], 700)
	binary.LittleEndian.PutUint16(definition[20:22], 9)
	binary.LittleEndian.PutUint16(definition[22:24], ClassLoadInitial)
	binary.LittleEndian.PutUint16(definition[56:58], 1)
	binary.LittleEndian.PutUint16(definition[58:60], 65)
	definition[24] = 0xab
	copy(definition[60:], "pkg/Thing")
	require.NoError(t, c.classDef(definition))
	require.Len(t, events, 1)
	require.Equal(t, ClassUpdateDefinition, events[0].Update)
	require.Equal(t, "inventory", events[0].PolicyName)
	require.Equal(t, uint32(47), events[0].PID)
	require.Equal(t, uint64(100), events[0].StartTicks)
	require.Equal(t, uint64(200), events[0].ExecKtime)
	require.Equal(t, "21.0.9", events[0].JVMVersion)
	require.Equal(t, uint64(9), events[0].Class.LoaderID)
	require.Equal(t, uint64(11), events[0].Class.Generation)
	require.Equal(t, "pkg/Thing", events[0].Class.Name)
	require.Equal(t, uint16(65), events[0].Class.ClassFileMajor)
	require.Equal(t, uint16(1), events[0].Class.ClassFileMinor)
	require.Equal(t, byte(0xab), events[0].Class.CallbackSHA256[0])
	require.True(t, events[0].Class.DigestAvailable)
	require.False(t, events[0].Class.Published)
	require.Zero(t, events[0].Class.SourceKind)
	require.True(t, events[0].StartupCapture)

	publication := make([]byte, 24)
	binary.LittleEndian.PutUint64(publication[0:8], 9)
	binary.LittleEndian.PutUint64(publication[8:16], 11)
	binary.LittleEndian.PutUint32(publication[16:20], 48)
	require.NoError(t, c.classPublished(publication))
	require.Len(t, events, 2)
	require.Equal(t, ClassUpdatePublication, events[1].Update)
	require.True(t, events[1].Class.Published)
	require.Equal(t, uint32(48), events[1].Class.DefiningTID)
	require.Zero(t, events[1].Class.SourceKind)

	url := "file:/tmp/a.jar"
	source := make([]byte, 24+len(url)+1) // 8-byte record alignment
	binary.LittleEndian.PutUint64(source[0:8], 9)
	binary.LittleEndian.PutUint64(source[8:16], 11)
	binary.LittleEndian.PutUint16(source[16:18], ClassSourceURL)
	binary.LittleEndian.PutUint16(source[18:20], uint16(len(url)))
	copy(source[24:], url)
	require.NoError(t, c.classSource(source))
	require.Len(t, events, 3)
	require.Equal(t, ClassUpdateSourceClaim, events[2].Update)
	require.Equal(t, url, events[2].Class.SourceURL)
	require.Equal(t, ClassSourceURL, events[2].Class.SourceKind)

	// Removing inventory emission leaves the method policy applied, but no
	// subsequent definition from this JVM enters the class event stream.
	c.mu.Lock()
	delete(c.applied, 7)
	require.True(t, c.applied[8])
	c.mu.Unlock()
	s.mu.Lock()
	delete(s.authorized[47], 7)
	delete(s.policies, 7)
	s.mu.Unlock()
	next := append([]byte(nil), definition...)
	binary.LittleEndian.PutUint64(next[8:16], 12)
	require.NoError(t, c.classDef(next))
	require.Len(t, events, 3)
}

func TestClassExportLossIsReportedOnNextUpdate(t *testing.T) {
	s := NewServer("/unused", nil)
	var events []ClassEvent
	s.SetClassEventSink(func(event ClassEvent) bool {
		events = append(events, event)
		return len(events) != 1
	})
	s.policies[7] = Policy{ID: 7, Inventory: true}
	s.authorized[47] = map[uint32]uint64{7: 100}
	c := &session{
		server: s, pid: 47, startTicks: 100, execKtime: 200,
		classes: make(map[uint64]classDefinition),
		applied: map[uint32]bool{7: true},
	}
	definition := make([]byte, 64)
	binary.LittleEndian.PutUint64(definition[8:16], 11)
	binary.LittleEndian.PutUint32(definition[16:20], 700)
	binary.LittleEndian.PutUint16(definition[20:22], 1)
	binary.LittleEndian.PutUint16(definition[22:24], ClassLoadInitial)
	definition[60] = 'A'
	require.NoError(t, c.classDef(definition))
	publication := make([]byte, 24)
	binary.LittleEndian.PutUint64(publication[8:16], 11)
	binary.LittleEndian.PutUint32(publication[16:20], 48)
	require.NoError(t, c.classPublished(publication))
	require.Len(t, events, 2)
	require.Zero(t, events[0].DroppedExportEvents)
	require.Equal(t, uint64(1), events[1].DroppedExportEvents)

	// A separate JVM does not inherit this session's export queue loss.
	s.authorized[48] = map[uint32]uint64{7: 101}
	other := &session{
		server: s, pid: 48, startTicks: 101, execKtime: 201,
		classes: make(map[uint64]classDefinition),
		applied: map[uint32]bool{7: true},
	}
	require.NoError(t, other.classDef(definition))
	require.Len(t, events, 3)
	require.Zero(t, events[2].DroppedExportEvents)
}
