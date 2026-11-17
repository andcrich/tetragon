// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

package javaagent

import (
	"encoding/hex"
	"fmt"
	"strings"
)

// Input rules run on a selected String or byte[] method argument before the
// method body. The bounds are also enforced by the native agent parser.
const (
	InputMaxGroups     = 4
	InputMaxConditions = 8
	InputMaxValue      = 64
	InputMaxArgument   = 15
	InputMaxLength     = 65536
)

const (
	InputString    uint8 = 1
	InputByteArray uint8 = 2
)

const (
	InputLogOnly      uint8 = 1
	InputDeny         uint8 = 2
	InputTerminateJVM uint8 = 3
)

const (
	InputUnknownIgnore uint8 = 1
	InputUnknownApply  uint8 = 2
)

const (
	InputLengthAtLeast uint8 = 1 + iota
	InputLengthAtMost
	InputLengthEquals
	InputLengthModulo
	InputAt
	InputEquals
	InputStartsWith
	InputEndsWith
	InputContains
)

type InputCondition struct {
	Operator uint8
	Number   int32
	Modulus  int32
	Offset   int32
	Value    []byte
}

type InputGroup struct {
	AllOf []InputCondition
}

type InputRule struct {
	Argument  uint8
	Kind      uint8
	Action    uint8
	OnUnknown uint8
	AnyOf     []InputGroup
}

func (r InputRule) Validate() error {
	if r.Argument > InputMaxArgument ||
		(r.Kind != InputString && r.Kind != InputByteArray) ||
		(r.Action < InputLogOnly || r.Action > InputTerminateJVM) ||
		(r.OnUnknown != InputUnknownIgnore && r.OnUnknown != InputUnknownApply) ||
		len(r.AnyOf) == 0 || len(r.AnyOf) > InputMaxGroups {
		return fmt.Errorf("invalid Java input rule header or group count")
	}
	for gi, group := range r.AnyOf {
		if len(group.AllOf) == 0 || len(group.AllOf) > InputMaxConditions {
			return fmt.Errorf("invalid Java input group %d condition count", gi)
		}
		for ci, c := range group.AllOf {
			if err := c.validate(); err != nil {
				return fmt.Errorf("Java input group %d condition %d: %w", gi, ci, err)
			}
			if r.Kind == InputString {
				for _, b := range c.Value {
					if b > 0x7f {
						return fmt.Errorf("Java String input values must be ASCII")
					}
				}
			}
		}
	}
	return nil
}

func (c InputCondition) validate() error {
	if c.Operator < InputLengthAtLeast || c.Operator > InputContains ||
		len(c.Value) > InputMaxValue {
		return fmt.Errorf("invalid operator or value length")
	}
	switch c.Operator {
	case InputLengthAtLeast, InputLengthAtMost, InputLengthEquals:
		if c.Number < 0 || c.Number > InputMaxLength || c.Modulus != 0 ||
			c.Offset != 0 || len(c.Value) != 0 {
			return fmt.Errorf("invalid length condition")
		}
	case InputLengthModulo:
		if c.Modulus < 1 || c.Modulus > InputMaxLength || c.Number < 0 ||
			c.Number >= c.Modulus || c.Offset != 0 || len(c.Value) != 0 {
			return fmt.Errorf("invalid modulo condition")
		}
	case InputAt:
		if c.Number != 0 || c.Modulus != 0 ||
			c.Offset <= -InputMaxLength || c.Offset >= InputMaxLength ||
			len(c.Value) != 1 {
			return fmt.Errorf("invalid indexed condition")
		}
	default:
		if c.Number != 0 || c.Modulus != 0 || c.Offset != 0 || len(c.Value) == 0 {
			return fmt.Errorf("invalid string/byte condition")
		}
	}
	return nil
}

// InputConditionFromPolicy validates the declarative operator fields and
// turns printable ASCII or hexadecimal values into the native wire form.
// A rule is data, never Java code or a Java regular expression.
func InputConditionFromPolicy(operator string, number, modulus, offset int32,
	value, valueHex string) (InputCondition, error) {
	ops := map[string]uint8{
		"LengthAtLeast": InputLengthAtLeast,
		"LengthAtMost":  InputLengthAtMost,
		"LengthEquals":  InputLengthEquals,
		"LengthModulo":  InputLengthModulo,
		"At":            InputAt,
		"Equals":        InputEquals,
		"StartsWith":    InputStartsWith,
		"EndsWith":      InputEndsWith,
		"Contains":      InputContains,
	}
	op, ok := ops[operator]
	if !ok || (value != "" && valueHex != "") {
		return InputCondition{}, fmt.Errorf("unsupported Java input operator or mixed values %q", operator)
	}
	var bytes []byte
	if valueHex != "" {
		var err error
		bytes, err = hex.DecodeString(valueHex)
		if err != nil {
			return InputCondition{}, fmt.Errorf("invalid Java input valueHex: %w", err)
		}
	} else if value != "" {
		for _, r := range value {
			if r < 0x20 || r > 0x7e {
				return InputCondition{}, fmt.Errorf("Java input value needs printable ASCII or valueHex")
			}
		}
		bytes = []byte(value)
	}
	c := InputCondition{Operator: op, Number: number, Modulus: modulus,
		Offset: offset, Value: bytes}
	if err := c.validate(); err != nil {
		return InputCondition{}, err
	}
	return c, nil
}

func InputRuleFromPolicy(argument uint8, kind, action, onUnknown string,
	groups []InputGroup) (*InputRule, error) {
	r := &InputRule{Argument: argument, AnyOf: groups}
	switch kind {
	case "String":
		r.Kind = InputString
	case "ByteArray":
		r.Kind = InputByteArray
	}
	switch action {
	case "LogOnly":
		r.Action = InputLogOnly
	case "Deny":
		r.Action = InputDeny
	case "TerminateJVM":
		r.Action = InputTerminateJVM
	}
	switch onUnknown {
	case "Ignore":
		r.OnUnknown = InputUnknownIgnore
	case "ApplyAction":
		r.OnUnknown = InputUnknownApply
	}
	if err := r.Validate(); err != nil {
		return nil, fmt.Errorf("invalid Java input rule (%s/%s/%s): %w",
			strings.TrimSpace(kind), strings.TrimSpace(action), strings.TrimSpace(onUnknown), err)
	}
	return r, nil
}

// InputArgumentSlot computes the JVM local-variable slot for the selected
// argument. The receiver occupies slot zero for instance methods. This is
// checked again by the native agent against each actual method descriptor.
func InputArgumentSlot(descriptor string, argument uint8, kind uint8, isStatic bool) (uint16, error) {
	if len(descriptor) < 3 || descriptor[0] != '(' || argument > InputMaxArgument {
		return 0, fmt.Errorf("invalid Java method descriptor or argument")
	}
	slot := uint16(0)
	if !isStatic {
		slot = 1
	}
	index := 0
	selectedSlot := uint16(0)
	found := false
	i := 1
	for i < len(descriptor) && descriptor[i] != ')' {
		start := i
		for i < len(descriptor) && descriptor[i] == '[' {
			i++
		}
		if i >= len(descriptor) {
			return 0, fmt.Errorf("invalid Java method descriptor")
		}
		wide := false
		if descriptor[i] == 'L' {
			end := strings.IndexByte(descriptor[i:], ';')
			if end <= 1 {
				return 0, fmt.Errorf("invalid object descriptor")
			}
			i += end + 1
		} else {
			if !strings.ContainsRune("BCDFIJSZ", rune(descriptor[i])) {
				return 0, fmt.Errorf("invalid primitive descriptor")
			}
			wide = start == i && (descriptor[i] == 'J' || descriptor[i] == 'D')
			i++
		}
		if index == int(argument) {
			selected := descriptor[start:i]
			if (kind == InputString && selected != "Ljava/lang/String;") ||
				(kind == InputByteArray && selected != "[B") {
				return 0, fmt.Errorf("argument %d is not the selected input kind", argument)
			}
			selectedSlot = slot
			found = true
		}
		slot++
		if wide {
			slot++
		}
		index++
	}
	if i >= len(descriptor) || descriptor[i] != ')' || i+1 >= len(descriptor) {
		return 0, fmt.Errorf("invalid Java method descriptor return type")
	}
	i++
	if descriptor[i] == 'V' {
		i++
	} else {
		for i < len(descriptor) && descriptor[i] == '[' {
			i++
		}
		if i >= len(descriptor) {
			return 0, fmt.Errorf("invalid Java method return type")
		}
		if descriptor[i] == 'L' {
			end := strings.IndexByte(descriptor[i:], ';')
			if end <= 1 {
				return 0, fmt.Errorf("invalid Java object return type")
			}
			i += end + 1
		} else if strings.ContainsRune("BCDFIJSZ", rune(descriptor[i])) {
			i++
		} else {
			return 0, fmt.Errorf("invalid Java method return type")
		}
	}
	if i != len(descriptor) {
		return 0, fmt.Errorf("invalid trailing Java method descriptor data")
	}
	if !found {
		return 0, fmt.Errorf("Java input argument %d absent", argument)
	}
	return selectedSlot, nil
}
