// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

//go:build !linux

package java

import (
	"errors"

	"github.com/cilium/tetragon/pkg/policyfilter"
	"github.com/cilium/tetragon/pkg/sensors"
	"github.com/cilium/tetragon/pkg/tracingpolicy"
)

func PrepareAgentStartup() error { return errors.New("Java startup agent requires Linux") }

type policyHandler struct{}

func init() { sensors.RegisterPolicyHandlerAtInit("java", policyHandler{}) }

func (policyHandler) PolicyHandler(
	_ tracingpolicy.TracingPolicy,
	_ policyfilter.PolicyID,
) (sensors.SensorIface, error) {
	return nil, nil
}
