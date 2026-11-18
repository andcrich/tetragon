// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

package java

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"path"
	"strings"

	"github.com/cilium/tetragon/pkg/javaagent"
	api "github.com/cilium/tetragon/pkg/k8s/apis/cilium.io/v1alpha1"
)

func missingEvidenceMode(value string) (uint32, error) {
	switch value {
	case "", "Restrict":
		return javaagent.MissingEvidenceRestrict, nil
	case "Ignore":
		return javaagent.MissingEvidenceIgnore, nil
	default:
		return 0, fmt.Errorf("Java missingEvidence %q is unsupported", value)
	}
}

// validateTrustRestrictions checks the policy before any future provenance
// backend attempts to load it. This validation does not enable enforcement.
func validateTrustRestrictions(r api.JavaRestrictions) error {
	switch r.Action {
	case "", "LogOnly", "Deny", "TerminateJVM":
	default:
		return fmt.Errorf("Java lower-trust action %q is unsupported", r.Action)
	}
	if len(r.Files) > 64 {
		return fmt.Errorf("Java lower-trust policy has more than 64 file rules")
	}
	for i, rule := range r.Files {
		if !strings.HasPrefix(rule.Path, "/") ||
			path.Clean(rule.Path) != rule.Path ||
			strings.ContainsRune(rule.Path, '\x00') {
			return fmt.Errorf("Java lower-trust files[%d].path must be absolute and canonical", i)
		}
		if rule.Match != "Exact" && rule.Match != "Tree" {
			return fmt.Errorf("Java lower-trust files[%d].match must be Exact or Tree", i)
		}
		if len(rule.Access) == 0 || len(rule.Access) > 2 {
			return fmt.Errorf("Java lower-trust files[%d].access requires Read, Write or both", i)
		}
		read, write := false, false
		for _, access := range rule.Access {
			switch access {
			case "Read":
				if read {
					return fmt.Errorf("Java lower-trust files[%d].access repeats Read", i)
				}
				read = true
			case "Write":
				if write {
					return fmt.Errorf("Java lower-trust files[%d].access repeats Write", i)
				}
				write = true
			default:
				return fmt.Errorf("Java lower-trust files[%d].access %q is unsupported", i, access)
			}
		}
	}
	return nil
}

func validatePatches(patches []api.JavaPatch) error {
	if len(patches) > 32 {
		return fmt.Errorf("Java policy has more than 32 patches")
	}
	selected := make(map[string]map[int32]struct{})
	for i, patch := range patches {
		if !isValidInternalClassName(patch.Class) || len(patch.Class) > 4096 {
			return fmt.Errorf("Java patches[%d].class must be an internal class name of at most 4096 bytes", i)
		}
		if len(patch.JavaFeatureVersions) == 0 || len(patch.JavaFeatureVersions) > 16 {
			return fmt.Errorf("Java patches[%d].javaFeatureVersions requires 1 to 16 versions", i)
		}
		versions := map[int32]struct{}{}
		for _, version := range patch.JavaFeatureVersions {
			if version < 1 || version > 255 {
				return fmt.Errorf("Java patches[%d].javaFeatureVersions entries must be between 1 and 255", i)
			}
			if _, ok := versions[version]; ok {
				return fmt.Errorf("Java patches[%d].javaFeatureVersions contains duplicate %d", i, version)
			}
			versions[version] = struct{}{}
			if selected[patch.Class] == nil {
				selected[patch.Class] = make(map[int32]struct{})
			}
			if _, used := selected[patch.Class][version]; used {
				return fmt.Errorf("Java patches[%d] overlaps another rule for class %s on Java %d", i, patch.Class, version)
			}
			selected[patch.Class][version] = struct{}{}
		}
		switch patch.Match {
		case "KnownBad":
			if len(patch.KnownBadSHA256) == 0 {
				return fmt.Errorf("Java patches[%d].knownBadSHA256 must be non-empty for Match=KnownBad", i)
			}
		case "NotKnownGood":
			if len(patch.KnownGoodSHA256) == 0 {
				return fmt.Errorf("Java patches[%d].knownGoodSHA256 must be non-empty for Match=NotKnownGood", i)
			}
			if len(patch.KnownBadSHA256) != 0 {
				return fmt.Errorf("Java patches[%d].knownBadSHA256 must be empty for Match=NotKnownGood", i)
			}
		default:
			return fmt.Errorf("Java patches[%d].match must be KnownBad or NotKnownGood", i)
		}
		if len(patch.KnownGoodSHA256) == 0 {
			return fmt.Errorf("Java patches[%d] requires non-empty knownGoodSHA256 to include replacement digest", i)
		}
		if len(patch.KnownBadSHA256) > 32 || len(patch.KnownGoodSHA256) > 32 {
			return fmt.Errorf("Java patches[%d] has more than 32 hashes in a list", i)
		}
		bad, err := validatePatchHashes(i, "knownBadSHA256", patch.KnownBadSHA256)
		if err != nil {
			return err
		}
		good, err := validatePatchHashes(i, "knownGoodSHA256", patch.KnownGoodSHA256)
		if err != nil {
			return err
		}
		if len(patch.ClassFile) == 0 || len(patch.ClassFile) > javaagent.PatchMaxClassFile {
			return fmt.Errorf("Java patches[%d].classFile must contain 1 to %d bytes", i, javaagent.PatchMaxClassFile)
		}
		wireSize := javaagent.MsgHdrSize + 12 + 2 + len(patch.Class) +
			len(patch.JavaFeatureVersions) +
			sha256.Size*(len(patch.KnownBadSHA256)+len(patch.KnownGoodSHA256)) +
			4 + len(patch.ClassFile)
		if wireSize > javaagent.MsgMaxSize {
			return fmt.Errorf("Java patches[%d] exceeds the %d-byte agent control packet", i, javaagent.MsgMaxSize)
		}
		class, major, err := patchClassIdentity(patch.ClassFile)
		if err != nil {
			return fmt.Errorf("Java patches[%d].classFile: %w", i, err)
		}
		if class != patch.Class {
			return fmt.Errorf("Java patches[%d].classFile declares %q, expected %q", i, class, patch.Class)
		}
		for _, version := range patch.JavaFeatureVersions {
			if major > uint16(version+44) {
				return fmt.Errorf("Java patches[%d].classFile major version %d exceeds Java %d", i, major, version)
			}
		}
		replacement := sha256.Sum256(patch.ClassFile)
		replacementHex := hex.EncodeToString(replacement[:])
		if _, ok := good[replacementHex]; !ok {
			return fmt.Errorf("Java patches[%d] replacement classFile SHA-256 must be in knownGoodSHA256", i)
		}
		for digest := range bad {
			if _, ok := good[digest]; ok {
				return fmt.Errorf("Java patches[%d] digest %s cannot be in both knownBadSHA256 and knownGoodSHA256", i, digest)
			}
		}
	}
	return nil
}

// patchClassIdentity reads the constant pool and this_class. It prevents a
// policy from supplying bytes for a different JVM class identity.
func patchClassIdentity(data []byte) (string, uint16, error) {
	if len(data) < 10 || binary.BigEndian.Uint32(data[:4]) != 0xcafebabe {
		return "", 0, fmt.Errorf("invalid class file header")
	}
	major := binary.BigEndian.Uint16(data[6:8])
	if major < 45 {
		return "", 0, fmt.Errorf("invalid class file major version %d", major)
	}
	count := int(binary.BigEndian.Uint16(data[8:10]))
	if count < 3 {
		return "", 0, fmt.Errorf("invalid constant pool")
	}
	type cpEntry struct {
		tag   byte
		value uint16
		text  string
	}
	cp := make([]cpEntry, count)
	off := 10
	for i := 1; i < count; i++ {
		if off >= len(data) {
			return "", 0, fmt.Errorf("truncated constant pool")
		}
		tag := data[off]
		off++
		cp[i].tag = tag
		n := 0
		switch tag {
		case 1:
			if len(data)-off < 2 {
				return "", 0, fmt.Errorf("truncated UTF8 constant")
			}
			n = int(binary.BigEndian.Uint16(data[off : off+2]))
			off += 2
			if len(data)-off < n {
				return "", 0, fmt.Errorf("truncated UTF8 constant")
			}
			cp[i].text = string(data[off : off+n])
		case 3, 4, 9, 10, 11, 12, 17, 18:
			n = 4
		case 5, 6:
			n = 8
		case 7, 8, 16, 19, 20:
			n = 2
			if len(data)-off >= 2 {
				cp[i].value = binary.BigEndian.Uint16(data[off : off+2])
			}
		case 15:
			n = 3
		default:
			return "", 0, fmt.Errorf("invalid constant pool tag %d", tag)
		}
		if len(data)-off < n {
			return "", 0, fmt.Errorf("truncated constant pool entry")
		}
		off += n
		if tag == 5 || tag == 6 {
			i++
		}
	}
	if len(data)-off < 6 {
		return "", 0, fmt.Errorf("truncated class declaration")
	}
	this := int(binary.BigEndian.Uint16(data[off+2 : off+4]))
	if this == 0 || this >= count || cp[this].tag != 7 {
		return "", 0, fmt.Errorf("invalid this_class")
	}
	name := int(cp[this].value)
	if name == 0 || name >= count || cp[name].tag != 1 ||
		!isValidInternalClassName(cp[name].text) {
		return "", 0, fmt.Errorf("invalid this_class name")
	}
	return cp[name].text, major, nil
}

func isValidInternalClassName(name string) bool {
	if name == "" || strings.ContainsAny(name, ".;[\x00") {
		return false
	}
	for _, segment := range strings.Split(name, "/") {
		if segment == "" {
			return false
		}
	}
	return true
}

func validatePatchHashes(index int, field string, hashes []string) (map[string]struct{}, error) {
	seen := make(map[string]struct{}, len(hashes))
	for _, value := range hashes {
		decoded, err := hex.DecodeString(value)
		if err != nil || len(decoded) != sha256.Size || value != strings.ToLower(value) {
			return nil, fmt.Errorf("Java patches[%d].%s entries must be lowercase 64-character SHA-256 hex", index, field)
		}
		if _, ok := seen[value]; ok {
			return nil, fmt.Errorf("Java patches[%d].%s contains duplicate digest %s", index, field, value)
		}
		seen[value] = struct{}{}
	}
	return seen, nil
}
