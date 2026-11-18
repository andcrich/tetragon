// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

// Package javaagent implements the tetragon side of the jvmti agent
// protocol: the control channel and the data ring buffer.
package javaagent

import (
	"encoding/binary"
	"fmt"
)

// Wire formats shared with the jvmti agent, mirrors jvmti/proto.h (keep
// in sync). All integers are little-endian, strings are encoded as u16
// length followed by the bytes.

const ProtoVersion = 7

// Control channel messages.
const (
	MsgMaxSize = 64 * 1024

	MsgHello        = 1
	MsgRing         = 2
	MsgHookAdd      = 3
	MsgPolicyCommit = 4
	MsgPolicyRemove = 5
	MsgAck          = 6
	MsgStartReady   = 7
	MsgStartSkip    = 8 // no loaded policy selects this JVM; continue without monitoring
	MsgPatchAdd     = 9

	HelloStartup  = 1
	HelloGCEvents = 2

	MsgHdrSize = 8 // u16 type, u16 flags, u32 seq
)

const (
	PatchKnownBad     = 1
	PatchNotKnownGood = 2
	PatchMaxClassFile = 60 * 1024
)

// Header is the fixed header on every control message.
type Header struct {
	Type  uint16
	Flags uint16
	Seq   uint32
}

// Message encodes a control message, rejecting payloads larger than the
// protocol's maximum packet size.
func (h Header) Message(payload []byte) ([]byte, error) {
	if len(payload)+MsgHdrSize > MsgMaxSize {
		return nil, fmt.Errorf("Java agent message too large: %d", len(payload)+MsgHdrSize)
	}
	out := make([]byte, MsgHdrSize+len(payload))
	binary.LittleEndian.PutUint16(out[0:2], h.Type)
	binary.LittleEndian.PutUint16(out[2:4], h.Flags)
	binary.LittleEndian.PutUint32(out[4:8], h.Seq)
	copy(out[MsgHdrSize:], payload)
	return out, nil
}

// ParseMessage decodes one complete SOCK_SEQPACKET control message.
func ParseMessage(data []byte) (Header, []byte, error) {
	if len(data) < MsgHdrSize || len(data) > MsgMaxSize {
		return Header{}, nil, fmt.Errorf("invalid Java agent message size %d", len(data))
	}
	h := Header{
		Type:  binary.LittleEndian.Uint16(data[0:2]),
		Flags: binary.LittleEndian.Uint16(data[2:4]),
		Seq:   binary.LittleEndian.Uint32(data[4:8]),
	}
	return h, data[MsgHdrSize:], nil
}

func appendString(dst []byte, value string) ([]byte, error) {
	if len(value) > 0xffff {
		return nil, fmt.Errorf("Java agent string too long: %d", len(value))
	}
	var size [2]byte
	binary.LittleEndian.PutUint16(size[:], uint16(len(value)))
	dst = append(dst, size[:]...)
	return append(dst, value...), nil
}

func readString(data []byte, off *int) (string, error) {
	if *off+2 > len(data) {
		return "", fmt.Errorf("truncated Java agent string length")
	}
	n := int(binary.LittleEndian.Uint16(data[*off : *off+2]))
	*off += 2
	if n > len(data)-*off {
		return "", fmt.Errorf("truncated Java agent string: need %d bytes", n)
	}
	s := string(data[*off : *off+n])
	*off += n
	return s, nil
}

type HookMethod struct {
	Name       string
	Descriptor string
	Input      *InputRule
}

type Hook struct {
	PolicyID uint32
	HookID   uint32
	Kind     uint8
	Class    string
	Methods  []HookMethod
}

// EncodeHook matches TG_MSG_HOOK_ADD in jvmti/proto.h.
func EncodeHook(h Hook) ([]byte, error) {
	if h.Kind != HookClass && h.Kind != HookPrefix && h.Kind != HookScopeAll {
		return nil, fmt.Errorf("invalid Java hook kind %d", h.Kind)
	}
	if h.Kind == HookScopeAll && (h.Class != "" || len(h.Methods) != 0) {
		return nil, fmt.Errorf("Java all-method scope cannot select a name")
	}
	if len(h.Methods) > 0xffff {
		return nil, fmt.Errorf("too many Java hook methods: %d", len(h.Methods))
	}
	out := make([]byte, 12)
	binary.LittleEndian.PutUint32(out[0:4], h.PolicyID)
	binary.LittleEndian.PutUint32(out[4:8], h.HookID)
	out[8] = h.Kind
	binary.LittleEndian.PutUint16(out[10:12], uint16(len(h.Methods)))
	var err error
	out, err = appendString(out, h.Class)
	if err != nil {
		return nil, err
	}
	for _, method := range h.Methods {
		out, err = appendString(out, method.Name)
		if err != nil {
			return nil, err
		}
		out, err = appendString(out, method.Descriptor)
		if err != nil {
			return nil, err
		}
		if method.Input == nil {
			out = append(out, 0)
			continue
		}
		if method.Descriptor == "" {
			return nil, fmt.Errorf("Java input rule needs an exact method descriptor")
		}
		if err := method.Input.Validate(); err != nil {
			return nil, err
		}
		out = append(out, 1, method.Input.Argument, method.Input.Kind,
			method.Input.Action, method.Input.OnUnknown, uint8(len(method.Input.AnyOf)))
		for _, group := range method.Input.AnyOf {
			out = append(out, uint8(len(group.AllOf)))
			for _, c := range group.AllOf {
				out = append(out, c.Operator)
				var numbers [12]byte
				binary.LittleEndian.PutUint32(numbers[0:4], uint32(c.Number))
				binary.LittleEndian.PutUint32(numbers[4:8], uint32(c.Modulus))
				binary.LittleEndian.PutUint32(numbers[8:12], uint32(c.Offset))
				out = append(out, numbers[:]...)
				out = append(out, uint8(len(c.Value)))
				out = append(out, c.Value...)
			}
		}
	}
	if len(out)+MsgHdrSize > MsgMaxSize {
		return nil, fmt.Errorf("encoded Java hook exceeds message limit")
	}
	return out, nil
}

func DecodeHook(data []byte) (Hook, error) {
	if len(data) < 14 {
		return Hook{}, fmt.Errorf("truncated Java hook")
	}
	h := Hook{
		PolicyID: binary.LittleEndian.Uint32(data[0:4]),
		HookID:   binary.LittleEndian.Uint32(data[4:8]),
		Kind:     data[8],
	}
	if h.Kind != HookClass && h.Kind != HookPrefix && h.Kind != HookScopeAll {
		return Hook{}, fmt.Errorf("invalid Java hook kind %d", h.Kind)
	}
	n := int(binary.LittleEndian.Uint16(data[10:12]))
	off := 12
	var err error
	h.Class, err = readString(data, &off)
	if err != nil {
		return Hook{}, err
	}
	h.Methods = make([]HookMethod, 0, n)
	for i := 0; i < n; i++ {
		var method HookMethod
		method.Name, err = readString(data, &off)
		if err != nil {
			return Hook{}, err
		}
		method.Descriptor, err = readString(data, &off)
		if err != nil {
			return Hook{}, err
		}
		if off >= len(data) {
			return Hook{}, fmt.Errorf("truncated Java input rule flag")
		}
		hasInput := data[off]
		off++
		if hasInput > 1 {
			return Hook{}, fmt.Errorf("invalid Java input rule flag")
		}
		if hasInput == 1 {
			if method.Descriptor == "" || len(data)-off < 5 {
				return Hook{}, fmt.Errorf("truncated Java input rule header")
			}
			rule := &InputRule{Argument: data[off], Kind: data[off+1],
				Action: data[off+2], OnUnknown: data[off+3]}
			groups := int(data[off+4])
			off += 5
			if groups == 0 || groups > InputMaxGroups {
				return Hook{}, fmt.Errorf("invalid Java input group count")
			}
			for g := 0; g < groups; g++ {
				if off >= len(data) {
					return Hook{}, fmt.Errorf("truncated Java input group")
				}
				count := int(data[off])
				off++
				if count == 0 || count > InputMaxConditions {
					return Hook{}, fmt.Errorf("invalid Java input condition count")
				}
				group := InputGroup{AllOf: make([]InputCondition, 0, count)}
				for j := 0; j < count; j++ {
					if len(data)-off < 14 {
						return Hook{}, fmt.Errorf("truncated Java input condition")
					}
					c := InputCondition{Operator: data[off],
						Number:  int32(binary.LittleEndian.Uint32(data[off+1 : off+5])),
						Modulus: int32(binary.LittleEndian.Uint32(data[off+5 : off+9])),
						Offset:  int32(binary.LittleEndian.Uint32(data[off+9 : off+13]))}
					valueLen := int(data[off+13])
					off += 14
					if valueLen > InputMaxValue || valueLen > len(data)-off {
						return Hook{}, fmt.Errorf("truncated Java input value")
					}
					c.Value = append([]byte(nil), data[off:off+valueLen]...)
					off += valueLen
					group.AllOf = append(group.AllOf, c)
				}
				rule.AnyOf = append(rule.AnyOf, group)
			}
			if err := rule.Validate(); err != nil {
				return Hook{}, err
			}
			method.Input = rule
		}
		h.Methods = append(h.Methods, method)
	}
	if off != len(data) {
		return Hook{}, fmt.Errorf("trailing bytes in Java hook: %d", len(data)-off)
	}
	if h.Kind == HookScopeAll && (h.Class != "" || len(h.Methods) != 0) {
		return Hook{}, fmt.Errorf("Java all-method scope cannot select a name")
	}
	return h, nil
}

// Hook kinds.
const (
	HookClass    = 1
	HookPrefix   = 2
	HookScopeAll = 3
)

// Data ring layout.
const (
	RingMagic   = 0x4a56544d
	RingVersion = 4
	RingHdrSize = 4096

	ringOffMagic           = 0
	ringOffVersion         = 4
	ringOffDataSize        = 8
	ringOffProducerPos     = 64
	ringOffConsumerPos     = 128
	ringOffDropped         = 192
	ringOffDroppedDefs     = 200
	ringOffNotify          = 208
	ringOffConsumerWaiting = 212
	ringOffDroppedSources  = 216
)

// Ring records.
const (
	RecAlign   = 8
	RecHdrSize = 8 // u32 len, u32 type

	RecPad            = 1
	RecMethodDef      = 2
	RecMethodEntry    = 3
	RecClassDef       = 4
	RecClassPublished = 5
	RecClassSource    = 6
	RecInputDecision  = 7
	ClassLoadInitial  = 1
	ClassLoadExisting = 2

	recMethodDefSize   = RecHdrSize + 40 // fixed part, strings follow
	recMethodEntrySize = RecHdrSize + 24
	recClassDefSize    = RecHdrSize + 60
)

// ClassSource records report the JVM's source claim for one definition.
// A URL is metadata and cannot establish higher trust by itself.
const (
	ClassSourceURL uint16 = iota + 1
	ClassSourceNullDomain
	ClassSourceNoCodeSource // no CodeSource or no CodeSource location; origin remains unproven
	ClassSourceUnavailable
)

const (
	ClassLoaderUnknown uint8 = iota
	ClassLoaderBootstrap
	ClassLoaderSystem
	ClassLoaderOther
)
