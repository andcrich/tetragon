// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

package javaagent

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestInputRuleRoundTrip(t *testing.T) {
	conditions := make([]InputCondition, 0, 3)
	for _, spec := range []struct {
		op                      string
		number, modulus, offset int32
		value                   string
	}{
		{"LengthAtLeast", 129, 0, 0, ""},
		{"LengthModulo", 1, 4, 0, ""},
		{"At", 0, 0, -1, "="},
	} {
		condition, err := InputConditionFromPolicy(spec.op, spec.number,
			spec.modulus, spec.offset, spec.value, "")
		require.NoError(t, err)
		conditions = append(conditions, condition)
	}
	rule, err := InputRuleFromPolicy(0, "ByteArray", "Deny", "ApplyAction",
		[]InputGroup{{AllOf: conditions}, {AllOf: []InputCondition{{Operator: InputStartsWith, Value: []byte("bad")}}}})
	require.NoError(t, err)
	want := Hook{PolicyID: 10, HookID: 2, Kind: HookClass,
		Class: "example/Decoder", Methods: []HookMethod{{
			Name: "decode", Descriptor: "([B[B)I", Input: rule,
		}}}
	encoded, err := EncodeHook(want)
	require.NoError(t, err)
	got, err := DecodeHook(encoded)
	require.NoError(t, err)
	require.Equal(t, want, got)
	for size := range encoded {
		_, err := DecodeHook(encoded[:size])
		require.Error(t, err, "prefix length %d", size)
	}
}

func TestInputRuleValidation(t *testing.T) {
	_, err := InputConditionFromPolicy("Contains", 0, 0, 0, "${jndi:", "")
	require.NoError(t, err)
	_, err = InputConditionFromPolicy("Contains", 0, 0, 0, "x", "78")
	require.Error(t, err)
	_, err = InputConditionFromPolicy("At", 0, 0, -1, "ab", "")
	require.Error(t, err)
	_, err = InputConditionFromPolicy("LengthModulo", 4, 4, 0, "", "")
	require.Error(t, err)
	_, err = InputRuleFromPolicy(0, "String", "Deny", "",
		[]InputGroup{{AllOf: []InputCondition{{Operator: InputEquals, Value: []byte("x")}}}})
	require.Error(t, err)
	_, err = InputRuleFromPolicy(0, "String", "Deny", "Ignore", nil)
	require.Error(t, err)
}

func TestInputArgumentSlot(t *testing.T) {
	for _, tc := range []struct {
		desc     string
		arg      uint8
		kind     uint8
		static   bool
		wantSlot uint16
	}{
		{"([B[B)I", 0, InputByteArray, false, 1},
		{"([B[B)I", 1, InputByteArray, false, 2},
		{"(JDLjava/lang/String;)V", 2, InputString, false, 5},
		{"(JDLjava/lang/String;)V", 2, InputString, true, 4},
	} {
		slot, err := InputArgumentSlot(tc.desc, tc.arg, tc.kind, tc.static)
		require.NoError(t, err)
		require.Equal(t, tc.wantSlot, slot)
	}
	_, err := InputArgumentSlot("([B)V", 1, InputByteArray, false)
	require.Error(t, err)
	_, err = InputArgumentSlot("(Ljava/lang/String;)V", 0, InputByteArray, false)
	require.Error(t, err)
	for _, descriptor := range []string{
		"([B", "([B)", "([B)Vextra", "([B)[V", "([B)Q",
	} {
		_, err = InputArgumentSlot(descriptor, 0, InputByteArray, false)
		require.Error(t, err, "descriptor %q", descriptor)
	}
}
