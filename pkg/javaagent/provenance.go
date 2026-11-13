// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

package javaagent

// DefinitionIdentity must refer to one JVM execution and one accepted class
// generation. Names, loader pointers, and process IDs alone are not identities.
type DefinitionIdentity struct {
	PID        uint32
	StartTicks uint64
	LoaderID   uint64 // zero is the bootstrap loader
	Generation uint64
}

type ClassOrigin uint8

const (
	OriginUnresolved ClassOrigin = iota
	OriginMemory
	OriginWritableData
	OriginReadOnlyImageData
	OriginUnsupportedMount
)

type ClassTrust uint8

const (
	TrustUnknown ClassTrust = iota
	TrustLower
	TrustHigher
)

// ClassEvidence is provided by a source collector, not inferred from a Java
// CodeSource, path, loader name, read-only flag, or matching bytes alone.
// SourceBytesBound links the selected source read to the callback bytes;
// FinalBytesBound links the submitted bytes to JVM publication. An agent
// transformation needs its own verified transition between those stages.
type ClassEvidence struct {
	Identity                   DefinitionIdentity
	LoadKind                   uint16
	Origin                     ClassOrigin
	BackingDataVerified        bool
	SourceBytesBound           bool
	FinalBytesBound            bool
	DefinitionPublished        bool
	HistoricalDefinitionProven bool
	AgentTransformed           bool
	AgentTransformVerified     bool
	EvidenceLost               bool
}

type ClassClassification struct {
	Trust  ClassTrust
	Reason string
}

func ClassifyClass(e ClassEvidence) ClassClassification {
	if e.EvidenceLost || e.Identity.PID == 0 || e.Identity.StartTicks == 0 ||
		e.Identity.Generation == 0 ||
		(e.LoadKind != ClassLoadInitial && e.LoadKind != ClassLoadExisting) {
		return ClassClassification{TrustUnknown, "class definition evidence incomplete"}
	}
	switch e.Origin {
	case OriginMemory:
		return ClassClassification{TrustLower, "memory definition"}
	case OriginWritableData:
		return ClassClassification{TrustLower, "writable backing data"}
	case OriginUnsupportedMount:
		return ClassClassification{TrustLower, "unsupported source mount"}
	case OriginReadOnlyImageData:
		if e.AgentTransformed && !e.AgentTransformVerified {
			return ClassClassification{TrustLower, "unverified class transformation"}
		}
		if e.LoadKind == ClassLoadExisting && !e.HistoricalDefinitionProven {
			return ClassClassification{TrustUnknown, "preexisting class source unproven"}
		}
		if e.BackingDataVerified && e.SourceBytesBound && e.FinalBytesBound &&
			e.DefinitionPublished {
			return ClassClassification{TrustHigher, "verified read-only image definition"}
		}
	}
	return ClassClassification{TrustUnknown, "class source not fully proven"}
}
