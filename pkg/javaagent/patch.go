// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

package javaagent

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
)

// Patch describes a replacement selected by the digest of the class bytes
// presented to this agent. JVM retransformation can only apply a replacement
// whose class schema is compatible with an already loaded class.
type Patch struct {
	PolicyID, PatchID uint32
	Class             string
	Match             uint8
	Versions          []uint8
	Bad, Good         [][sha256.Size]byte
	ClassFile         []byte
}

func PatchFromPolicy(policyID, patchID uint32, class, match string, versions []int32,
	bad, good []string, classFile []byte) (Patch, error) {
	p := Patch{PolicyID: policyID, PatchID: patchID, Class: class,
		ClassFile: append([]byte(nil), classFile...)}
	switch match {
	case "KnownBad":
		p.Match = PatchKnownBad
	case "NotKnownGood":
		p.Match = PatchNotKnownGood
	default:
		return Patch{}, fmt.Errorf("unknown match %q", match)
	}
	for _, v := range versions {
		if v < 1 || v > 255 {
			return Patch{}, fmt.Errorf("invalid Java feature version %d", v)
		}
		p.Versions = append(p.Versions, uint8(v))
	}
	for _, entry := range bad {
		digest, err := parsePatchDigest(entry)
		if err != nil {
			return Patch{}, err
		}
		p.Bad = append(p.Bad, digest)
	}
	for _, entry := range good {
		digest, err := parsePatchDigest(entry)
		if err != nil {
			return Patch{}, err
		}
		p.Good = append(p.Good, digest)
	}
	return p, nil
}

func parsePatchDigest(s string) ([sha256.Size]byte, error) {
	var digest [sha256.Size]byte
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != sha256.Size {
		return digest, fmt.Errorf("invalid SHA-256 digest %q", s)
	}
	copy(digest[:], b)
	return digest, nil
}

// EncodePatch mirrors TG_MSG_PATCH_ADD. The size bound is deliberate: a
// control packet is atomic, so an oversized replacement is rejected before
// any JVM receives a partial rule.
func EncodePatch(p Patch) ([]byte, error) {
	if p.Match != PatchKnownBad && p.Match != PatchNotKnownGood {
		return nil, fmt.Errorf("invalid patch match %d", p.Match)
	}
	if len(p.Versions) == 0 || len(p.Versions) > 16 ||
		len(p.Bad) > 32 || len(p.Good) == 0 || len(p.Good) > 32 ||
		len(p.ClassFile) == 0 || len(p.ClassFile) > PatchMaxClassFile {
		return nil, fmt.Errorf("invalid patch list or replacement size")
	}
	if p.Match == PatchKnownBad && len(p.Bad) == 0 ||
		p.Match == PatchNotKnownGood && len(p.Bad) != 0 {
		return nil, fmt.Errorf("invalid patch trigger digest list")
	}
	digest := sha256.Sum256(p.ClassFile)
	found := false
	for _, good := range p.Good {
		if good == digest {
			found = true
		}
	}
	if !found {
		return nil, fmt.Errorf("replacement digest is not known good")
	}
	out := make([]byte, 12)
	binary.LittleEndian.PutUint32(out[:4], p.PolicyID)
	binary.LittleEndian.PutUint32(out[4:8], p.PatchID)
	out[8], out[9], out[10], out[11] = p.Match,
		uint8(len(p.Versions)), uint8(len(p.Bad)), uint8(len(p.Good))
	var err error
	out, err = appendString(out, p.Class)
	if err != nil {
		return nil, err
	}
	out = append(out, p.Versions...)
	for _, d := range p.Bad {
		out = append(out, d[:]...)
	}
	for _, d := range p.Good {
		out = append(out, d[:]...)
	}
	var size [4]byte
	binary.LittleEndian.PutUint32(size[:], uint32(len(p.ClassFile)))
	out = append(out, size[:]...)
	out = append(out, p.ClassFile...)
	if len(out)+MsgHdrSize > MsgMaxSize {
		return nil, fmt.Errorf("encoded patch exceeds message limit")
	}
	return out, nil
}
