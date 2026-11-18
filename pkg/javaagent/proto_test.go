// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

package javaagent

import (
	"encoding/binary"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestControlMessageAndHookRoundTrip(t *testing.T) {
	want := Hook{
		PolicyID: 7,
		HookID:   2,
		Kind:     HookPrefix,
		Class:    "example/",
		Methods: []HookMethod{
			{Name: "run", Descriptor: "(I)V"},
			{Name: "run", Descriptor: ""},
		},
	}
	payload, err := EncodeHook(want)
	require.NoError(t, err)
	msg, err := (Header{Type: MsgHookAdd, Seq: 19}).Message(payload)
	require.NoError(t, err)
	h, gotPayload, err := ParseMessage(msg)
	require.NoError(t, err)
	require.Equal(t, Header{Type: MsgHookAdd, Seq: 19}, h)
	got, err := DecodeHook(gotPayload)
	require.NoError(t, err)
	require.Equal(t, want, got)
}

func TestDecodeHookRejectsTruncationAndTrailingData(t *testing.T) {
	payload, err := EncodeHook(Hook{PolicyID: 1, HookID: 0, Kind: HookClass, Class: "pkg/Foo"})
	require.NoError(t, err)
	_, err = DecodeHook(payload[:len(payload)-1])
	require.Error(t, err)
	_, err = DecodeHook(append(payload, 1))
	require.Error(t, err)
}

func TestRingDrainAndMethodEventDecode(t *testing.T) {
	ring, err := NewRing(1 << 20)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, ring.Close()) })
	data := ring.data[RingHdrSize:]
	// One METHOD_ENTRY record, as emitted by the JVMTI producer.
	binary.LittleEndian.PutUint32(data[0:4], 32)
	binary.LittleEndian.PutUint32(data[4:8], RecMethodEntry)
	binary.LittleEndian.PutUint64(data[8:16], 0x1234)
	binary.LittleEndian.PutUint64(data[16:24], 999)
	binary.LittleEndian.PutUint32(data[24:28], 44)
	binary.LittleEndian.PutUint64(ring.data[ringOffProducerPos:], 32)
	var got Record
	require.NoError(t, ring.Drain(func(record Record) error {
		got = Record{Type: record.Type, Data: append([]byte(nil), record.Data...)}
		return nil
	}))
	require.Equal(t, uint32(RecMethodEntry), got.Type)
	require.Equal(t, uint64(0x1234), binary.LittleEndian.Uint64(got.Data[:8]))
	require.Equal(t, uint64(999), binary.LittleEndian.Uint64(got.Data[8:16]))
	require.Equal(t, uint32(44), binary.LittleEndian.Uint32(got.Data[16:20]))
	require.Equal(t, uint64(32), binary.LittleEndian.Uint64(ring.data[ringOffConsumerPos:]))
}

func TestRingDrainSkipsWrapPadding(t *testing.T) {
	ring, err := NewRing(1 << 20)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, ring.Close()) })
	dataSize := uint64(len(ring.data) - RingHdrSize)
	data := ring.data[RingHdrSize:]
	// The producer writes a 16 byte PAD record, then wraps to offset zero.
	pad := data[dataSize-16:]
	binary.LittleEndian.PutUint32(pad[0:4], 16)
	binary.LittleEndian.PutUint32(pad[4:8], RecPad)
	entry := data[:32]
	binary.LittleEndian.PutUint32(entry[0:4], 32)
	binary.LittleEndian.PutUint32(entry[4:8], RecMethodEntry)
	binary.LittleEndian.PutUint64(entry[8:16], 9)
	binary.LittleEndian.PutUint64(ring.data[ringOffConsumerPos:], dataSize-16)
	binary.LittleEndian.PutUint64(ring.data[ringOffProducerPos:], dataSize+32)
	var records int
	require.NoError(t, ring.Drain(func(record Record) error {
		records++
		require.Equal(t, uint32(RecMethodEntry), record.Type)
		return nil
	}))
	require.Equal(t, 1, records)
	require.Equal(t, dataSize+32, binary.LittleEndian.Uint64(ring.data[ringOffConsumerPos:]))
}

func TestRingDrainRejectsOverrun(t *testing.T) {
	ring, err := NewRing(1 << 20)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, ring.Close()) })
	binary.LittleEndian.PutUint64(ring.data[ringOffProducerPos:], 1<<20+1)
	require.ErrorContains(t, ring.Drain(func(Record) error { return nil }), "overran")
}

func TestMethodDefinitionAndEntrySubmission(t *testing.T) {
	var got []any
	s := NewServer("/unused", func(
		pid, tid uint32,
		ktime, methodID uint64,
		class, method, desc, policy, message string,
		tags []string,
	) {
		got = append(got, []any{pid, tid, ktime, methodID, class, method, desc, policy, message, tags})
	})
	s.policies[3] = Policy{
		ID:   3,
		Name: "policy",
		Meta: map[uint32]HookMetadata{
			4: {Message: "hit", Tags: []string{"one"}},
		},
	}
	c := &session{server: s, pid: 123, startTicks: 456,
		methods: make(map[uint64]methodDefinition), classes: make(map[uint64]classDefinition)}
	for _, source := range []struct {
		loader, generation uint64
		kind               uint16
	}{
		{7, 9, ClassLoadInitial},
		{8, 10, ClassLoadExisting},
		{7, 11, ClassLoadExisting},
	} {
		class := make([]byte, 64) // identity, callback digest, name, padding.
		binary.LittleEndian.PutUint64(class[:8], source.loader)
		binary.LittleEndian.PutUint64(class[8:16], source.generation)
		binary.LittleEndian.PutUint32(class[16:20], 128)
		binary.LittleEndian.PutUint16(class[20:22], 3)
		binary.LittleEndian.PutUint16(class[22:24], source.kind)
		class[24] = 0xab
		binary.LittleEndian.PutUint16(class[56:58], 0)
		binary.LittleEndian.PutUint16(class[58:60], 65)
		copy(class[60:], "a/B")
		require.NoError(t, c.classDef(class))
		require.Equal(t, byte(0xab), c.classes[source.generation].evidence.CallbackDigest[0])
		require.Equal(t, uint16(65), c.classes[source.generation].classFileMajor)
		require.Equal(t, TrustUnknown, ClassifyClass(c.classes[source.generation].evidence).Trust)
	}
	def := make([]byte, 56) // 40 bytes fixed, 9 bytes of strings, and padding.
	binary.LittleEndian.PutUint64(def[0:8], 0x55)
	binary.LittleEndian.PutUint64(def[8:16], 7)  // class-loader identity
	binary.LittleEndian.PutUint64(def[16:24], 9) // definition generation
	binary.LittleEndian.PutUint32(def[24:28], 3)
	binary.LittleEndian.PutUint32(def[28:32], 4)
	binary.LittleEndian.PutUint16(def[32:34], 3)
	binary.LittleEndian.PutUint16(def[34:36], 3)
	binary.LittleEndian.PutUint16(def[36:38], 3)
	binary.LittleEndian.PutUint16(def[38:40], ClassLoadInitial)
	copy(def[40:], "a/Brun()V")
	require.NoError(t, c.methodDef(def))
	require.Equal(t, uint64(7), c.methods[0x55].loaderID)
	require.Equal(t, uint64(9), c.methods[0x55].generation)
	other := append([]byte(nil), def...)
	binary.LittleEndian.PutUint64(other[0:8], 0x56)
	binary.LittleEndian.PutUint64(other[8:16], 8)
	binary.LittleEndian.PutUint64(other[16:24], 10)
	binary.LittleEndian.PutUint16(other[38:40], ClassLoadExisting)
	require.NoError(t, c.methodDef(other))
	require.Equal(t, uint64(8), c.methods[0x56].loaderID)
	require.Equal(t, uint64(10), c.methods[0x56].generation)
	require.Equal(t, uint16(ClassLoadExisting), c.methods[0x56].loadKind)
	redefined := append([]byte(nil), other...)
	binary.LittleEndian.PutUint64(redefined[0:8], 0x57)
	binary.LittleEndian.PutUint64(redefined[8:16], 7)
	binary.LittleEndian.PutUint64(redefined[16:24], 11)
	require.NoError(t, c.methodDef(redefined))
	require.Equal(t, uint64(7), c.methods[0x57].loaderID)
	require.Equal(t, uint64(11), c.methods[0x57].generation)
	require.Len(t, c.methods, 3)
	conflict := append([]byte(nil), def...)
	binary.LittleEndian.PutUint64(conflict[8:16], 8)
	require.ErrorContains(t, c.methodDef(conflict), "changed identity")
	missingGeneration := append([]byte(nil), def...)
	binary.LittleEndian.PutUint64(missingGeneration[16:24], 0)
	require.ErrorContains(t, c.methodDef(missingGeneration), "invalid Java method definition identity")
	unknownLoadKind := append([]byte(nil), def...)
	binary.LittleEndian.PutUint16(unknownLoadKind[38:40], 3)
	require.ErrorContains(t, c.methodDef(unknownLoadKind), "invalid Java method definition identity")
	missingClass := append([]byte(nil), def...)
	binary.LittleEndian.PutUint64(missingClass[0:8], 0x58)
	binary.LittleEndian.PutUint64(missingClass[16:24], 12)
	require.ErrorContains(t, c.methodDef(missingClass), "no matching class callback")
	require.Len(t, c.methods, 3)
	entry := make([]byte, 24)
	binary.LittleEndian.PutUint64(entry[0:8], 0x55)
	binary.LittleEndian.PutUint64(entry[8:16], 1234)
	binary.LittleEndian.PutUint32(entry[16:20], 456)
	require.NoError(t, c.methodEntry(entry))
	require.Len(t, got, 1)
	values := got[0].([]any)
	require.Equal(t, uint32(123), values[0])
	require.Equal(t, uint32(456), values[1])
	require.Equal(t, uint64(1234), values[2])
	require.Equal(t, stableMethodID("a/B", "run", "()V"), values[3])
	require.Equal(t, "a/B", values[4])
	require.Equal(t, "run", values[5])
	require.Equal(t, "()V", values[6])
	require.Equal(t, "policy", values[7])
	require.Equal(t, "hit", values[8])
}

func TestClassPublicationRequiresExactInitialDefinition(t *testing.T) {
	c := &session{pid: 123, startTicks: 456,
		classes: make(map[uint64]classDefinition)}
	for _, source := range []struct {
		loader, generation uint64
		kind               uint16
	}{
		{7, 9, ClassLoadInitial},
		{8, 10, ClassLoadExisting},
	} {
		class := make([]byte, 64)
		binary.LittleEndian.PutUint64(class[:8], source.loader)
		binary.LittleEndian.PutUint64(class[8:16], source.generation)
		binary.LittleEndian.PutUint32(class[16:20], 128)
		binary.LittleEndian.PutUint16(class[20:22], 3)
		binary.LittleEndian.PutUint16(class[22:24], source.kind)
		copy(class[60:], "a/B")
		require.NoError(t, c.classDef(class))
	}
	publication := make([]byte, 24)
	binary.LittleEndian.PutUint64(publication[:8], 8)
	binary.LittleEndian.PutUint64(publication[8:16], 9)
	binary.LittleEndian.PutUint32(publication[16:20], 77)
	require.ErrorContains(t, c.classPublished(publication), "unmatched")
	require.False(t, c.classes[9].evidence.DefinitionPublished)
	binary.LittleEndian.PutUint64(publication[:8], 7)
	require.NoError(t, c.classPublished(publication))
	require.True(t, c.classes[9].evidence.DefinitionPublished)
	require.Equal(t, uint32(77), c.classes[9].evidence.Identity.DefiningTID)
	require.Equal(t, TrustUnknown, ClassifyClass(c.classes[9].evidence).Trust)
	require.ErrorContains(t, c.classPublished(publication), "duplicate")
	binary.LittleEndian.PutUint64(publication[:8], 8)
	binary.LittleEndian.PutUint64(publication[8:16], 10)
	require.ErrorContains(t, c.classPublished(publication), "unmatched")
	require.ErrorContains(t, c.classPublished(publication[:23]), "size")
	binary.LittleEndian.PutUint32(publication[16:20], 0)
	require.ErrorContains(t, c.classPublished(publication), "thread")
}

func TestClassSourceClaimCannotPromoteTrust(t *testing.T) {
	c := &session{pid: 123, startTicks: 456,
		classes: map[uint64]classDefinition{9: {
			evidence: ClassEvidence{Identity: DefinitionIdentity{
				PID: 123, StartTicks: 456, LoaderID: 7, Generation: 9,
			}, LoadKind: ClassLoadInitial},
		}}}
	url := "file:/opt/app/trusted.jar"
	record := make([]byte, 24+len(url)+(RecAlign-(24+len(url))%RecAlign)%RecAlign)
	binary.LittleEndian.PutUint64(record[:8], 7)
	binary.LittleEndian.PutUint64(record[8:16], 9)
	binary.LittleEndian.PutUint16(record[16:18], ClassSourceURL)
	binary.LittleEndian.PutUint16(record[18:20], uint16(len(url)))
	record[20] = ClassLoaderSystem
	copy(record[24:], url)
	require.NoError(t, c.classSource(record))
	require.Equal(t, url, c.classes[9].evidence.SourceURL)
	require.Equal(t, uint8(ClassLoaderSystem), c.classes[9].evidence.SourceLoaderKind)
	require.Equal(t, TrustUnknown, ClassifyClass(c.classes[9].evidence).Trust)
	require.ErrorContains(t, c.classSource(record), "duplicate")
	wrong := append([]byte(nil), record...)
	binary.LittleEndian.PutUint64(wrong[:8], 8)
	require.ErrorContains(t, c.classSource(wrong), "unmatched")
	invalid := append([]byte(nil), record...)
	binary.LittleEndian.PutUint16(invalid[16:18], ClassSourceNullDomain)
	require.ErrorContains(t, c.classSource(invalid), "invalid")
}
