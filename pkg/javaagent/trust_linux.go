// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

//go:build linux

package javaagent

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/tetragon/pkg/logger"
)

// TrustBackend is a policy-scoped, bounded startup profile. The maps are
// created by the Java sensor, not by the agent. The exact native source path
// and the loader-origin source path publish distinct proof modes.
type TrustBackend struct {
	Targets          *ebpf.Map
	Classes          *ebpf.Map
	SourceProof      *ebpf.Map
	SourceReads      *ebpf.Map
	ClassStage       *ebpf.Map
	ClassIDs         *ebpf.Map
	NativeObjectPath string
	NativeAgentPath  string
	// MissingEvidence affects only the policy action for an unknown stack.
	// It never creates a positive class trust record.
	MissingEvidence uint32
}

// Exact ABIs of jclass_identity and jclass_stage. Both maps are policy
// scoped and populated by kernel observations of this agent's class markers.
type classIdentityKey struct {
	TGID       uint32
	Reserved   uint32
	ExecKtime  uint64
	LoaderID   uint64
	Generation uint64
}

type classIdentityValue struct {
	DefiningTID   uint32
	DefiningNsTID uint32
	Published     uint8
	Invalid       uint8
	Reserved      uint16
}

type classStageKey struct {
	TGID       uint32
	TID        uint32
	ExecKtime  uint64
	LoaderID   uint64
	Generation uint64
}

type classStageValue struct {
	CallbackAddr           uint64
	SubmittedAddr          uint64
	CallbackLen            uint32
	SubmittedLen           uint32
	LoadKind               uint16
	Stage                  uint8
	Invalid                uint8
	CallbackSubmittedEqual uint8
	Reserved               [3]byte
}

type trustTargetKey struct {
	TGID      uint32
	Reserved  uint32
	ExecKtime uint64
}

type trustTargetValue struct {
	Armed           uint32
	MissingEvidence uint32
	Debug           uint32
	Reserved        uint32
}

type trustClassKey struct {
	TGID       uint32
	Reserved   uint32
	ExecKtime  uint64
	LoaderID   uint64
	Generation uint64
}

type trustClassValue struct {
	Trust    uint32
	Reserved uint32
}

// Exact ABI of jclass_srcproof. Only the native source BPF producer may
// publish this record; the agent's URL and callback digest cannot create it.
type sourceProofValue struct {
	Attempt        uint64
	SourceSequence uint64
	Klass          uint64
	ConstantPool   uint64
	BackingInode   uint64
	BackingDev     uint32
	SourceLength   uint32
	FinalLength    uint32
	BackingReads   uint32
	BackingRole    uint32
	ProofFlags     uint32
	SourceMode     uint8
	Invalid        uint8
	Reserved       uint16
	Padding        uint32
}

const (
	sourceStored   = 1
	sourceDeflated = 2
	sourceJIMAGE   = 3
	sourceLower    = 1
)

const (
	proofRead uint32 = 1 << iota
	proofDecode
	proofCallback
	proofSubmitted
	proofParser
	proofFactory
	proofDictionary
	proofTransform
	proofAgentOutput
)

const (
	trustLower  = 1
	trustHigher = 2
)

const (
	MissingEvidenceRestrict uint32 = iota
	MissingEvidenceIgnore
)

type trustBinding struct {
	backend   *TrustBackend
	target    trustTargetKey
	published map[trustClassKey]struct{}
	native    *nativeCollector
}

// classSubmissionWitness requires the kernel's callback, submission and
// ClassPrepare records for this exact process execution and generation. A
// changed submission is reported separately: this witness does not prove the
// final JVM parser bytes or the source of the callback bytes.
func classSubmissionWitness(backend *TrustBackend, e ClassEvidence,
	callbackLen uint32) (classStageValue, bool) {
	if backend == nil || backend.ClassStage == nil || backend.ClassIDs == nil ||
		e.Identity.PID == 0 || e.Identity.ExecKtime == 0 ||
		e.Identity.Generation == 0 || e.Identity.DefiningTID == 0 ||
		callbackLen == 0 {
		return classStageValue{}, false
	}
	identityKey := classIdentityKey{
		TGID: e.Identity.PID, ExecKtime: e.Identity.ExecKtime,
		LoaderID: e.Identity.LoaderID, Generation: e.Identity.Generation,
	}
	var identity classIdentityValue
	if err := backend.ClassIDs.Lookup(&identityKey, &identity); err != nil ||
		identity.Invalid != 0 || identity.Published != 1 ||
		identity.DefiningTID == 0 ||
		identity.DefiningNsTID != e.Identity.DefiningTID {
		return classStageValue{}, false
	}
	stageKey := classStageKey{
		TGID: e.Identity.PID, TID: identity.DefiningTID,
		ExecKtime: e.Identity.ExecKtime, LoaderID: e.Identity.LoaderID,
		Generation: e.Identity.Generation,
	}
	var stage classStageValue
	if err := backend.ClassStage.Lookup(&stageKey, &stage); err != nil ||
		stage.Invalid != 0 || stage.Stage != 3 ||
		stage.LoadKind != e.LoadKind ||
		stage.CallbackAddr == 0 || stage.SubmittedAddr == 0 ||
		stage.CallbackLen != callbackLen || stage.SubmittedLen == 0 ||
		stage.CallbackSubmittedEqual > 1 {
		return classStageValue{}, false
	}
	return stage, true
}

func classSourceProofWitness(backend *TrustBackend, e ClassEvidence,
	stage classStageValue) bool {
	if backend == nil || backend.SourceProof == nil {
		return false
	}
	key := trustClassKey{TGID: e.Identity.PID,
		ExecKtime: e.Identity.ExecKtime, LoaderID: e.Identity.LoaderID,
		Generation: e.Identity.Generation}
	var proof sourceProofValue
	if err := backend.SourceProof.Lookup(&key, &proof); err != nil {
		return false
	}
	flags := proofRead | proofCallback | proofSubmitted |
		proofParser | proofFactory | proofDictionary
	if proof.SourceMode == sourceDeflated {
		flags |= proofDecode
	}
	if stage.CallbackSubmittedEqual == 0 {
		flags |= proofTransform | proofAgentOutput
	}
	return proof.Invalid == 0 && proof.Reserved == 0 &&
		(proof.SourceMode == sourceStored || proof.SourceMode == sourceDeflated ||
			proof.SourceMode == sourceJIMAGE) &&
		proof.BackingRole == sourceLower && proof.BackingInode != 0 &&
		proof.BackingDev != 0 && proof.BackingReads != 0 &&
		proof.Attempt != 0 && proof.SourceSequence != 0 &&
		proof.Klass != 0 && proof.ConstantPool != 0 &&
		proof.SourceLength == stage.CallbackLen &&
		proof.FinalLength == stage.SubmittedLen && proof.ProofFlags == flags
}

// prepareTrust runs only for a fresh startup connection after the marker and
// operation programs have loaded, before START_READY releases application
// threads. Missing execution identity is a hard enrollment failure.
func (c *session) prepareTrust(p Policy) error {
	if p.Trust == nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.startup || !c.gcEvents || c.execKtime == 0 || c.pid == 0 || c.startTicks == 0 ||
		p.Trust.Targets == nil || p.Trust.Classes == nil ||
		p.Trust.SourceProof == nil ||
		p.Trust.SourceReads == nil ||
		p.Trust.ClassStage == nil ||
		p.Trust.ClassIDs == nil ||
		processExecKtime(c.pid) != c.execKtime {
		return errors.New("Java trust enrollment lacks a fresh exact JVM execution")
	}
	if start, err := processStartTicks(int(c.pid)); err != nil || start != c.startTicks {
		return errors.New("Java trust enrollment process identity changed")
	}
	if c.trust == nil {
		c.trust = make(map[uint32]*trustBinding)
	}
	if _, exists := c.trust[p.ID]; exists {
		return fmt.Errorf("Java trust policy %d is already enrolled", p.ID)
	}
	key := trustTargetKey{TGID: c.pid, ExecKtime: c.execKtime}
	if p.Trust.MissingEvidence != MissingEvidenceRestrict &&
		p.Trust.MissingEvidence != MissingEvidenceIgnore {
		return errors.New("unsupported Java missing-evidence behavior")
	}
	value := trustTargetValue{
		Armed: 1, MissingEvidence: p.Trust.MissingEvidence,
	}
	if os.Getenv("TETRAGON_JAVA_PROVENANCE_DEBUG") == "1" {
		value.Debug = 1
	}
	native, err := startNativeCollector(c.pid, c.startTicks,
		c.execKtime, p.Trust)
	if err != nil {
		return fmt.Errorf("prepare exact Java native source collector: %w", err)
	}
	if err := p.Trust.Targets.Update(&key, &value, ebpf.UpdateNoExist); err != nil {
		_ = native.Close()
		return fmt.Errorf("arm exact Java trust target: %w", err)
	}
	if start, err := processStartTicks(int(c.pid)); err != nil ||
		start != c.startTicks || processExecKtime(c.pid) != c.execKtime {
		_ = p.Trust.Targets.Delete(&key)
		_ = native.Close()
		return errors.New("Java trust enrollment process identity changed while arming")
	}
	c.trust[p.ID] = &trustBinding{
		backend: p.Trust, target: key,
		published: make(map[trustClassKey]struct{}),
		native:    native,
	}
	if value.Debug != 0 {
		logger.GetLogger().Info("Java trust target armed",
			"pid", c.pid, "execKtime", c.execKtime,
			"policyID", p.ID,
			"missingEvidence", p.Trust.MissingEvidence)
	}
	return nil
}

// publishTrust keeps a proven lower definition distinct from missing evidence.
// The loader-origin profile uses its JAR source claim only after a separate
// read establishes the artifact's actual backing role. It does not claim the
// exact byte chain required by the native source profile.
func (c *session) publishTrust(def classDefinition) error {
	e := def.evidence
	debug := os.Getenv("TETRAGON_JAVA_PROVENANCE_DEBUG") == "1"
	if e.LoadKind != ClassLoadInitial || !e.DefinitionPublished {
		if debug {
			logger.GetLogger().Info("Java class trust skipped before publication",
				"pid", c.pid, "generation", e.Identity.Generation,
				"loadKind", e.LoadKind,
				"definitionPublished", e.DefinitionPublished)
		}
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.trustPoison {
		if debug {
			logger.GetLogger().Info("Java class trust skipped after evidence loss",
				"pid", c.pid, "generation", e.Identity.Generation)
		}
		return nil
	}
	for _, binding := range c.trust {
		stage, witnessed := classSubmissionWitness(binding.backend, e,
			def.callbackLen)
		if !witnessed {
			if debug {
				logger.GetLogger().Info("Java class submission witness missing",
					"pid", c.pid, "generation", e.Identity.Generation,
					"loaderID", e.Identity.LoaderID,
					"className", def.name)
			}
			continue
		}
		candidate := e
		if candidate.Origin == OriginUnresolved &&
			classSourceProofWitness(binding.backend, e, stage) {
			candidate.Origin = OriginReadOnlyImageData
			candidate.BackingDataVerified = true
			candidate.SourceBytesBound = true
			candidate.FinalBytesBound = true
			candidate.AgentTransformed = stage.CallbackSubmittedEqual == 0
			candidate.AgentTransformVerified = candidate.AgentTransformed
		}
		if candidate.Origin == OriginUnresolved &&
			e.SourceKind == ClassSourceURL {
			var origin ClassOrigin
			var err error
			if strings.HasPrefix(e.SourceURL, "jrt:") {
				origin, err = runtimeModulesRole(c.pid, c.startTicks,
					c.execKtime, e.SourceURL, binding.native,
					binding.backend.SourceReads)
			} else {
				origin, err = sourceArtifactRole(c.pid, c.startTicks,
					c.execKtime, e.SourceURL, def.name, def.callbackLen,
					e.CallbackDigest, binding.backend.SourceReads)
			}
			if err == nil {
				candidate.Origin = origin
				if origin == OriginReadOnlyImageData {
					candidate.LoaderSourceVerified = true
					candidate.TrustedAgentSubmission = true
					candidate.AgentTransformed = stage.CallbackSubmittedEqual == 0
				}
				if debug {
					logger.GetLogger().Info("Java loader source backing observed",
						"pid", c.pid, "generation", e.Identity.Generation,
						"loaderID", e.Identity.LoaderID,
						"sourceURL", e.SourceURL,
						"origin", origin)
				}
			} else if debug {
				logger.GetLogger().Info("Java loader source remains unknown",
					"pid", c.pid, "generation", e.Identity.Generation,
					"loaderID", e.Identity.LoaderID,
					"sourceURL", e.SourceURL,
					"error", err)
			}
		}
		if candidate.Origin == OriginUnresolved {
			candidate.Origin = sourceClaimMemoryOrigin(e)
		}
		classification := ClassifyClass(candidate).Trust
		if debug {
			logger.GetLogger().Info("Java class trust classification",
				"pid", c.pid, "generation", e.Identity.Generation,
				"loaderID", e.Identity.LoaderID,
				"className", def.name,
				"sourceKind", e.SourceKind,
				"sourceLoaderKind", e.SourceLoaderKind,
				"origin", candidate.Origin,
				"classification", classification,
				"submissionWitness", witnessed)
		}
		if classification == TrustUnknown {
			continue
		}
		key := trustClassKey{
			TGID: c.pid, ExecKtime: c.execKtime,
			LoaderID: e.Identity.LoaderID, Generation: e.Identity.Generation,
		}
		if _, exists := binding.published[key]; exists {
			if debug {
				logger.GetLogger().Info("Java class trust already published",
					"pid", c.pid, "generation", e.Identity.Generation,
					"loaderID", e.Identity.LoaderID)
			}
			continue
		}
		value := trustClassValue{Trust: trustLower}
		if classification == TrustHigher {
			value.Trust = trustHigher
		}
		if err := binding.backend.Classes.Update(&key, &value, ebpf.UpdateNoExist); err != nil {
			return fmt.Errorf("publish exact Java class trust: %w", err)
		}
		binding.published[key] = struct{}{}
		if debug {
			logger.GetLogger().Info("Java class trust published",
				"pid", c.pid, "generation", e.Identity.Generation,
				"loaderID", e.Identity.LoaderID,
				"trust", value.Trust)
		}
	}
	return nil
}

func (c *session) hasTrustPolicies() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.trust) != 0 && !c.trustPoison
}

func (c *session) hasPublishedTrust(def classDefinition) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	key := trustClassKey{TGID: c.pid, ExecKtime: c.execKtime,
		LoaderID:   def.evidence.Identity.LoaderID,
		Generation: def.evidence.Identity.Generation}
	for _, binding := range c.trust {
		if _, ok := binding.published[key]; !ok {
			return false
		}
	}
	return true
}

// ClassPrepare can precede the enclosing native define return. Retry only
// this bounded set of definitions until their complete kernel proof arrives.
// Expiry leaves them unknown; no incomplete record can become higher trust.
func (c *session) retryPendingTrust() error {
	checked := 0
	for generation, deadline := range c.trustPending {
		if checked == 64 {
			break
		}
		checked++
		if time.Now().After(deadline) || !c.hasTrustPolicies() {
			delete(c.trustPending, generation)
			continue
		}
		def, ok := c.classes[generation]
		if !ok || !def.evidence.DefinitionPublished {
			delete(c.trustPending, generation)
			continue
		}
		if err := c.publishTrust(def); err != nil {
			return err
		}
		if c.hasPublishedTrust(def) {
			delete(c.trustPending, generation)
		}
	}
	return nil
}

// demoteTrust clears positive class decisions when the ring or control
// connection ends. The target remains armed, so unknown code stays lower.
func (c *session) demoteTrust() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.trustPoison = true
	c.demoteTrustLocked()
}

func (c *session) poisonTrust() {
	c.demoteTrust()
}

func (c *session) demoteTrustLocked() {
	for _, binding := range c.trust {
		if binding.native != nil {
			if os.Getenv("TETRAGON_JAVA_PROVENANCE_DEBUG") == "1" {
				logger.GetLogger().Info("Java provenance session demoting trust",
					"pid", c.pid, "execKtime", c.execKtime)
			}
			_ = binding.native.Close()
			binding.native = nil
		}
		for key := range binding.published {
			_ = binding.backend.Classes.Delete(&key)
			delete(binding.published, key)
		}
	}
}

func (c *session) removeTrust(id uint32) {
	c.mu.Lock()
	defer c.mu.Unlock()
	binding := c.trust[id]
	if binding == nil {
		return
	}
	for key := range binding.published {
		_ = binding.backend.Classes.Delete(&key)
	}
	if binding.native != nil {
		if os.Getenv("TETRAGON_JAVA_PROVENANCE_DEBUG") == "1" {
			logger.GetLogger().Info("Java provenance policy removing collector",
				"pid", c.pid, "execKtime", c.execKtime,
				"policyID", id)
		}
		_ = binding.native.Close()
	}
	_ = binding.backend.Targets.Delete(&binding.target)
	delete(c.trust, id)
}
