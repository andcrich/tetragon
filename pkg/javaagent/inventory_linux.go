// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

//go:build linux

package javaagent

import "sort"

// ObservedClass describes one definition reported by the JVMTI agent. The
// source URL is a JVM claim, not verified backing evidence. A definition may
// have unloaded since it was observed; this is not a live-class query.
type ObservedClass struct {
	LoaderID         uint64
	Generation       uint64
	Name             string // JVM internal form, empty for an unnamed definition
	LoadKind         uint16
	DefiningTID      uint32
	Published        bool
	ByteLength       uint32
	CallbackSHA256   [32]byte
	DigestAvailable  bool
	ClassFileMinor   uint16
	ClassFileMajor   uint16
	SourceKind       uint16
	SourceLoaderKind uint8
	SourceURL        string
}

// ClassInventorySnapshot contains the classes observed in one JVM session.
// StartupCapture and loss counters let consumers distinguish a complete
// startup observation from late attachment or dropped evidence. It contains
// no assertion that every observed class is still loaded or higher trust.
type ClassInventorySnapshot struct {
	PID                 uint32
	StartTicks          uint64
	ExecKtime           uint64
	JVMVersion          string
	StartupCapture      bool
	DroppedDefinitions  uint64
	DroppedSourceClaims uint64
	Classes             []ObservedClass
}

// ClassInventory returns a bounded, consistent snapshot of every attached
// JVM's observed definitions. Sessions are copied under the server lock;
// class records are copied under their own lock so policy updates are not
// blocked by a large inventory read.
func (s *Server) ClassInventory() []ClassInventorySnapshot {
	type sessionState struct {
		c              *session
		droppedDefs    uint64
		droppedSources uint64
	}
	s.mu.Lock()
	sessions := make([]sessionState, 0, len(s.sessions))
	for c := range s.sessions {
		_, droppedDefs := c.ring.Dropped()
		sessions = append(sessions, sessionState{
			c: c, droppedDefs: droppedDefs,
			droppedSources: c.ring.DroppedSourceClaims(),
		})
	}
	s.mu.Unlock()
	result := make([]ClassInventorySnapshot, 0, len(sessions))
	for _, state := range sessions {
		c := state.c
		snapshot := ClassInventorySnapshot{
			PID: c.pid, StartTicks: c.startTicks, ExecKtime: c.execKtime,
			JVMVersion: c.jvmVersion, StartupCapture: c.startup,
			DroppedDefinitions:  state.droppedDefs,
			DroppedSourceClaims: state.droppedSources,
		}
		c.classMu.RLock()
		snapshot.Classes = make([]ObservedClass, 0, len(c.classes))
		for _, definition := range c.classes {
			e := definition.evidence
			snapshot.Classes = append(snapshot.Classes, ObservedClass{
				LoaderID: e.Identity.LoaderID, Generation: e.Identity.Generation,
				Name: definition.name, LoadKind: e.LoadKind,
				DefiningTID:      e.Identity.DefiningTID,
				Published:        e.DefinitionPublished,
				ByteLength:       definition.callbackLen,
				CallbackSHA256:   e.CallbackDigest,
				DigestAvailable:  definition.callbackLen <= 128*1024,
				ClassFileMinor:   definition.classFileMinor,
				ClassFileMajor:   definition.classFileMajor,
				SourceKind:       e.SourceKind,
				SourceLoaderKind: e.SourceLoaderKind,
				SourceURL:        e.SourceURL,
			})
		}
		c.classMu.RUnlock()
		sort.Slice(snapshot.Classes, func(i, j int) bool {
			a, b := snapshot.Classes[i], snapshot.Classes[j]
			if a.LoaderID != b.LoaderID {
				return a.LoaderID < b.LoaderID
			}
			return a.Generation < b.Generation
		})
		result = append(result, snapshot)
	}
	sort.Slice(result, func(i, j int) bool {
		if result[i].PID != result[j].PID {
			return result[i].PID < result[j].PID
		}
		if result[i].StartTicks != result[j].StartTicks {
			return result[i].StartTicks < result[j].StartTicks
		}
		return result[i].ExecKtime < result[j].ExecKtime
	})
	return result
}
