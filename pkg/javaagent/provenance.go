// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

package javaagent

// DefinitionIdentity must refer to one JVM execution and one accepted class
// generation. Names, loader pointers, and process IDs alone are not identities.
type DefinitionIdentity struct {
	PID         uint32
	StartTicks  uint64
	ExecKtime   uint64 // Tetragon exec generation; start ticks survive exec
	DefiningTID uint32 // thread that supplied the class callback bytes
	LoaderID    uint64 // zero is the bootstrap loader
	Generation  uint64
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

// ClassEvidence distinguishes exact byte proof from the loader-origin
// profile, which checks the backing of the JAR named by that loader.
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
	// LoaderSourceVerified means the loader's reported artifact was
	// pinned in this JVM's mount namespace and its actual data layer checked.
	// JAR entries also match the callback digest; jrt module claims use the
	// pinned runtime modules artifact without per-class byte attestation.
	// This is an origin profile, not proof of the JVM parser bytes.
	LoaderSourceVerified bool
	// TrustedAgentSubmission accepts our pinned JVMTI agent's observed
	// submission and ClassPrepare transition in the loader-source profile.
	TrustedAgentSubmission bool
	EvidenceLost           bool
	// SourceKind and SourceURL come from the JVM's ProtectionDomain. They are
	// claims, not verified backing or byte-to-file proof.
	SourceKind       uint16
	SourceLoaderKind uint8
	SourceURL        string
	// CallbackDigest identifies the bytes seen in ClassFileLoadHook. It
	// cannot establish a source until compared with bytes from an exact
	// read-only backing file for this definition.
	CallbackDigest [32]byte
}

type ClassClassification struct {
	Trust  ClassTrust
	Reason string
}

// A non-bootstrap definition whose JVM protection domain has no code source
// has no artifact to bind to a read-only mount. Its class bytes were supplied
// to the VM in memory by a loader; the loader may have read or changed those
// bytes before definition. An unavailable source claim remains unresolved.
func sourceClaimMemoryOrigin(e ClassEvidence) ClassOrigin {
	if e.Identity.LoaderID != 0 &&
		(e.SourceKind == ClassSourceNullDomain ||
			e.SourceKind == ClassSourceNoCodeSource) {
		return OriginMemory
	}
	return OriginUnresolved
}

func ClassifyClass(e ClassEvidence) ClassClassification {
	if e.EvidenceLost || e.Identity.PID == 0 || e.Identity.StartTicks == 0 ||
		e.Identity.ExecKtime == 0 ||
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
		return ClassClassification{TrustUnknown, "unsupported source mount"}
	case OriginReadOnlyImageData:
		if e.AgentTransformed && !e.AgentTransformVerified &&
			!e.TrustedAgentSubmission {
			return ClassClassification{TrustUnknown, "unverified class transformation"}
		}
		if e.LoadKind == ClassLoadExisting && !e.HistoricalDefinitionProven {
			return ClassClassification{TrustUnknown, "preexisting class source unproven"}
		}
		if e.Identity.DefiningTID != 0 && e.LoaderSourceVerified &&
			e.TrustedAgentSubmission && e.DefinitionPublished {
			return ClassClassification{TrustHigher, "loader read-only source"}
		}
		if e.Identity.DefiningTID != 0 && e.BackingDataVerified &&
			e.SourceBytesBound && e.FinalBytesBound &&
			e.DefinitionPublished {
			return ClassClassification{TrustHigher, "verified read-only image definition"}
		}
	}
	return ClassClassification{TrustUnknown, "class source not fully proven"}
}

// EffectiveStackTrust preserves a lower-trust caller through trusted helper
// frames. An empty or partly unproven stack is unknown; it cannot establish a
// higher-trust operation. The caller supplies frames from one verified JVM
// execution and invocation, not asynchronous method-entry events.
func EffectiveStackTrust(frames []ClassClassification) ClassTrust {
	if len(frames) == 0 {
		return TrustUnknown
	}
	unknown := false
	for _, frame := range frames {
		switch frame.Trust {
		case TrustLower:
			return TrustLower
		case TrustHigher:
			continue
		default:
			unknown = true
		}
	}
	if unknown {
		return TrustUnknown
	}
	return TrustHigher
}

// RestrictAsLower models the default missing-evidence behavior. A policy may
// instead ignore an unknown operation; that does not change its classification.
func RestrictAsLower(trust ClassTrust) bool {
	return trust != TrustHigher
}
