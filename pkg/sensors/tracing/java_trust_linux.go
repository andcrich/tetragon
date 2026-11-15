// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

//go:build linux

package tracing

import (
	"fmt"
	"path/filepath"

	"github.com/cilium/tetragon/pkg/config"
	api "github.com/cilium/tetragon/pkg/k8s/apis/cilium.io/v1alpha1"
	"github.com/cilium/tetragon/pkg/option"
	"github.com/cilium/tetragon/pkg/policyfilter"
	"github.com/cilium/tetragon/pkg/sensors"
	"github.com/cilium/tetragon/pkg/sensors/program"
	"github.com/cilium/tetragon/pkg/tracingpolicy"
)

// BuildJavaTrustLSMSensor reuses ordinary LSM selector, action, and event
// handling with a separate core that checks JVMTI method scope first. Its
// caller must share java_scopes with the marker program and stage exact JVM
// targets before arming; this function alone cannot enable restrictions.
func BuildJavaTrustLSMSensor(
	policy tracingpolicy.TracingPolicy,
	filterID policyfilter.PolicyID,
	hooks []api.LsmHookSpec,
) (*sensors.Sensor, []*program.Program, error) {
	if !config.EnableV61Progs() || len(hooks) == 0 {
		return nil, nil, fmt.Errorf("Java trust LSM requires v6.1 and at least one operation hook")
	}
	spec := policy.TpSpec().DeepCopy()
	spec.LsmHooks = append([]api.LsmHookSpec(nil), hooks...)
	info, err := newPolicyInfoFromSpec(
		policy.TpDomain(), policy.TpNamespace(), policy.TpName(),
		filterID, spec, nil,
	)
	if err != nil {
		return nil, nil, err
	}
	sensor, err := createGenericLsmSensor(spec, "java_trust_lsm", info)
	if err != nil {
		return nil, nil, err
	}
	var cores []*program.Program
	for _, prog := range sensor.Progs {
		if prog.Type != "generic_lsm" || prog.Label != "lsm/generic_lsm_core" {
			continue
		}
		if filepath.Base(prog.Name) != "bpf_generic_lsm_core_v61.o" {
			_ = sensor.DestroyHook()
			return nil, nil, fmt.Errorf("Java trust requires v6.1 generic LSM core, got %q", prog.Name)
		}
		object := "bpf_java_trust_lsm_v61.o"
		if prog.Attach == "bprm_check_security" {
			object = "bpf_java_trust_exec_lsm_v61.o"
		}
		prog.Name = filepath.Join(option.Config.HubbleLib, object)
		cores = append(cores, prog)
	}
	if len(cores) != len(hooks) {
		_ = sensor.DestroyHook()
		return nil, nil, fmt.Errorf("Java trust LSM core count %d does not match hooks %d", len(cores), len(hooks))
	}
	return sensor, cores, nil
}
