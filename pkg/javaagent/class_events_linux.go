// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

//go:build linux

package javaagent

import (
	"os"

	"github.com/cilium/tetragon/pkg/logger"
)

// ClassUpdateKind identifies the observation that changed a definition.
// Definition is emitted before either publication or source information is
// required, so an unresolved definition is still visible to inventory users.
type ClassUpdateKind uint8

const (
	ClassUpdateDefinition ClassUpdateKind = iota + 1
	ClassUpdatePublication
	ClassUpdateSourceClaim
)

// ClassEvent is an unverified JVM observation. SourceURL is a JVM claim and
// none of these fields assert trusted backing or final parser bytes.
type ClassEvent struct {
	PID                 uint32
	StartTicks          uint64
	ExecKtime           uint64
	JVMVersion          string
	PolicyName          string
	Update              ClassUpdateKind
	Class               ObservedClass
	StartupCapture      bool
	DroppedDefinitions  uint64
	DroppedSourceClaims uint64
	DroppedExportEvents uint64
}

// ClassEventSink returns false if the event cannot enter the export queue.
// The server includes the resulting cumulative loss in later updates.
type ClassEventSink func(ClassEvent) bool

// SetClassEventSink installs the observer queue producer for class updates.
func (s *Server) SetClassEventSink(sink ClassEventSink) {
	s.mu.Lock()
	s.classSink = sink
	s.mu.Unlock()
}

func observedClass(definition classDefinition) ObservedClass {
	e := definition.evidence
	return ObservedClass{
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
	}
}

// emitClassUpdate selects only currently enrolled inventory policies. It is
// called after classMu is released so policy changes and inventory reads are
// not blocked by the observer queue.
func (c *session) emitClassUpdate(kind ClassUpdateKind, definition classDefinition) {
	if c.server == nil {
		return
	}
	c.mu.Lock()
	ids := make([]uint32, 0, len(c.applied))
	for id := range c.applied {
		ids = append(ids, id)
	}
	c.mu.Unlock()
	s := c.server
	s.mu.Lock()
	sink := s.classSink
	names := make([]string, 0, len(ids))
	if sink != nil {
		for _, id := range ids {
			if policy, ok := s.policies[id]; ok && policy.Inventory &&
				s.authorized[c.pid][id] == c.startTicks {
				names = append(names, policy.Name)
			}
		}
	}
	s.mu.Unlock()
	if os.Getenv("TETRAGON_JAVA_PROVENANCE_DEBUG") == "1" &&
		kind == ClassUpdateDefinition && definition.evidence.Identity.Generation <= 3 {
		logger.GetLogger().Info("Java class inventory routing",
			"pid", c.pid, "generation", definition.evidence.Identity.Generation,
			"appliedPolicies", ids, "inventoryPolicies", names,
			"sinkConfigured", sink != nil)
	}
	if len(names) == 0 {
		return
	}
	var droppedDefinitions, droppedSourceClaims uint64
	if c.ring != nil {
		_, droppedDefinitions = c.ring.Dropped()
		droppedSourceClaims = c.ring.DroppedSourceClaims()
	}
	base := ClassEvent{
		PID: c.pid, StartTicks: c.startTicks, ExecKtime: c.execKtime,
		JVMVersion: c.jvmVersion,
		Update:     kind, Class: observedClass(definition),
		StartupCapture:     c.startup,
		DroppedDefinitions: droppedDefinitions, DroppedSourceClaims: droppedSourceClaims,
	}
	for _, name := range names {
		base.PolicyName = name
		base.DroppedExportEvents = c.classExportDropped.Load()
		if !sink(base) {
			c.classExportDropped.Add(1)
		}
	}
}
