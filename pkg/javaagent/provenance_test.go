// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

package javaagent

import "testing"

func completeImageEvidence() ClassEvidence {
	return ClassEvidence{
		Identity:            DefinitionIdentity{PID: 12, StartTicks: 34, ExecKtime: 45, DefiningTID: 67, LoaderID: 0, Generation: 56},
		LoadKind:            ClassLoadInitial,
		Origin:              OriginReadOnlyImageData,
		BackingDataVerified: true,
		SourceBytesBound:    true,
		FinalBytesBound:     true,
		DefinitionPublished: true,
	}
}

func TestClassTrustNeedsEveryPositiveLink(t *testing.T) {
	complete := completeImageEvidence()
	if got := ClassifyClass(complete); got.Trust != TrustHigher {
		t.Fatalf("complete evidence: %+v", got)
	}
	for name, change := range map[string]func(*ClassEvidence){
		"process identity":      func(e *ClassEvidence) { e.Identity.StartTicks = 0 },
		"exec generation":       func(e *ClassEvidence) { e.Identity.ExecKtime = 0 },
		"defining thread":       func(e *ClassEvidence) { e.Identity.DefiningTID = 0 },
		"definition generation": func(e *ClassEvidence) { e.Identity.Generation = 0 },
		"backing data":          func(e *ClassEvidence) { e.BackingDataVerified = false },
		"source bytes":          func(e *ClassEvidence) { e.SourceBytesBound = false },
		"final bytes":           func(e *ClassEvidence) { e.FinalBytesBound = false },
		"publication":           func(e *ClassEvidence) { e.DefinitionPublished = false },
		"lost evidence":         func(e *ClassEvidence) { e.EvidenceLost = true },
	} {
		e := complete
		change(&e)
		if got := ClassifyClass(e); got.Trust == TrustHigher {
			t.Errorf("%s promoted incomplete evidence: %+v", name, got)
		}
	}
}

func TestClassTrustRejectsUnprovenExistingAndTransform(t *testing.T) {
	e := completeImageEvidence()
	e.LoadKind = ClassLoadExisting
	if got := ClassifyClass(e); got.Trust == TrustHigher {
		t.Fatalf("existing class promoted without history: %+v", got)
	}
	e.HistoricalDefinitionProven = true
	if got := ClassifyClass(e); got.Trust != TrustHigher {
		t.Fatalf("verified history rejected: %+v", got)
	}
	e.LoadKind = ClassLoadInitial
	e.AgentTransformed = true
	e.AgentTransformVerified = false
	if got := ClassifyClass(e); got.Trust != TrustUnknown {
		t.Fatalf("unverified transform not kept unknown: %+v", got)
	}
	e.AgentTransformVerified = true
	if got := ClassifyClass(e); got.Trust != TrustHigher {
		t.Fatalf("verified transform rejected: %+v", got)
	}
}

func TestLoaderSourceProfileNeedsIndependentBackingAndSubmission(t *testing.T) {
	e := ClassEvidence{
		Identity: DefinitionIdentity{PID: 12, StartTicks: 34, ExecKtime: 45,
			DefiningTID: 67, Generation: 56},
		LoadKind: ClassLoadInitial, Origin: OriginReadOnlyImageData,
		DefinitionPublished: true, LoaderSourceVerified: true,
		TrustedAgentSubmission: true, AgentTransformed: true,
	}
	if got := ClassifyClass(e); got.Trust != TrustHigher {
		t.Fatalf("loader source profile rejected: %+v", got)
	}
	for name, change := range map[string]func(*ClassEvidence){
		"no backing":      func(e *ClassEvidence) { e.LoaderSourceVerified = false },
		"no submission":   func(e *ClassEvidence) { e.TrustedAgentSubmission = false },
		"not published":   func(e *ClassEvidence) { e.DefinitionPublished = false },
		"writable source": func(e *ClassEvidence) { e.Origin = OriginWritableData },
		"lost evidence":   func(e *ClassEvidence) { e.EvidenceLost = true },
	} {
		incomplete := e
		change(&incomplete)
		if got := ClassifyClass(incomplete); got.Trust == TrustHigher {
			t.Errorf("%s promoted: %+v", name, got)
		}
	}
}

func TestOtherClassOriginsNeverPromote(t *testing.T) {
	for _, origin := range []ClassOrigin{
		OriginUnresolved, OriginMemory, OriginWritableData, OriginUnsupportedMount,
	} {
		e := completeImageEvidence()
		e.Origin = origin
		if got := ClassifyClass(e); got.Trust == TrustHigher {
			t.Errorf("origin %d promoted: %+v", origin, got)
		}
	}
}

func TestKnownLowerAndMissingEvidenceStayDistinct(t *testing.T) {
	for _, origin := range []ClassOrigin{OriginMemory, OriginWritableData} {
		e := completeImageEvidence()
		e.Origin = origin
		if got := ClassifyClass(e); got.Trust != TrustLower {
			t.Errorf("known lower origin %d: %+v", origin, got)
		}
	}
	for _, origin := range []ClassOrigin{OriginUnresolved, OriginUnsupportedMount} {
		e := completeImageEvidence()
		e.Origin = origin
		if got := ClassifyClass(e); got.Trust != TrustUnknown {
			t.Errorf("missing evidence origin %d: %+v", origin, got)
		}
	}
}

func TestNonBootstrapDefinitionWithoutArtifactIsMemoryOrigin(t *testing.T) {
	e := completeImageEvidence()
	e.Identity.LoaderID = 7
	for _, kind := range []uint16{ClassSourceNullDomain, ClassSourceNoCodeSource} {
		e.SourceKind = kind
		if got := sourceClaimMemoryOrigin(e); got != OriginMemory {
			t.Errorf("source kind %d: origin %d, want memory", kind, got)
		}
	}
	for _, kind := range []uint16{0, ClassSourceURL, ClassSourceUnavailable} {
		e.SourceKind = kind
		if got := sourceClaimMemoryOrigin(e); got != OriginUnresolved {
			t.Errorf("source kind %d: origin %d, want unresolved", kind, got)
		}
	}
	e.Identity.LoaderID = 0
	for _, kind := range []uint16{ClassSourceNullDomain, ClassSourceNoCodeSource} {
		e.SourceKind = kind
		if got := sourceClaimMemoryOrigin(e); got != OriginUnresolved {
			t.Errorf("bootstrap source kind %d: origin %d, want unresolved", kind, got)
		}
	}
}

func TestEffectiveStackTrustKeepsCallerRestrictions(t *testing.T) {
	higher := ClassClassification{Trust: TrustHigher}
	lower := ClassClassification{Trust: TrustLower}
	unknown := ClassClassification{Trust: TrustUnknown}
	for _, tc := range []struct {
		name   string
		frames []ClassClassification
		want   ClassTrust
	}{
		{"independent higher", []ClassClassification{higher, higher}, TrustHigher},
		{"lower through higher helper", []ClassClassification{lower, higher}, TrustLower},
		{"higher calls lower", []ClassClassification{higher, lower}, TrustLower},
		{"unproven helper", []ClassClassification{higher, unknown}, TrustUnknown},
		{"empty stack", nil, TrustUnknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := EffectiveStackTrust(tc.frames)
			if got != tc.want {
				t.Fatalf("EffectiveStackTrust() = %d, want %d", got, tc.want)
			}
			if RestrictAsLower(got) != (tc.want != TrustHigher) {
				t.Fatalf("incorrect restriction decision for trust %d", got)
			}
		})
	}
}
