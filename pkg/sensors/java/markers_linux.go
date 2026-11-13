// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

//go:build linux

package java

import (
	"fmt"
	"path/filepath"
	"runtime"

	"github.com/cilium/tetragon/pkg/config"
	"github.com/cilium/tetragon/pkg/option"
	"github.com/cilium/tetragon/pkg/sensors"
	"github.com/cilium/tetragon/pkg/sensors/base"
	"github.com/cilium/tetragon/pkg/sensors/program"
	"github.com/cilium/tetragon/pkg/tracingpolicy"
)

// These probes preserve kernel-owned process and task identity alongside the
// agent's class and method markers. They cannot classify a class as trusted:
// actual backing reads and final JVM bytes need independent proof.
func javaMarkerPrograms(policy tracingpolicy.TracingPolicy) ([]*program.Program, []*program.Map, error) {
	if runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64" {
		return nil, nil, fmt.Errorf("Java class markers are unsupported on architecture %q", runtime.GOARCH)
	}
	if !config.EnableV61Progs() {
		return nil, nil, fmt.Errorf("Java class markers require the v6.1 BPF program set")
	}
	agent := filepath.Join(filepath.Dir(optionSocketPath()), "tetragon-jvmti.so")
	type marker struct {
		object, section, programName, symbol string
	}
	markers := []marker{
		{"bpf_java_class_stage_v61.o", "uprobe/java_class_stage", "java_class_stage", "tg_java_class_bytes_transition"},
		{"bpf_java_class_stage_v61.o", "uprobe/java_class_published", "java_class_published", "tg_java_class_publication_transition"},
		{"bpf_java_method_scope_v61.o", "uprobe/java_method_scope", "java_method_scope", "tg_java_scope_transition"},
	}
	progs := make([]*program.Program, 0, len(markers))
	for _, m := range markers {
		prog := program.Builder(
			filepath.Join(option.Config.HubbleLib, m.object),
			fmt.Sprintf("%s:%s", agent, m.symbol),
			m.section, m.programName, "java_marker",
		).SetAttachData(&program.UprobeAttachData{
			Path: agent, Symbol: m.symbol,
		}).SetPolicy(policy.TpName())
		progs = append(progs, prog)
	}
	maps := []*program.Map{
		program.MapUserFrom(base.ExecveMap),
		program.MapBuilderPolicy("jclass_stage", progs...),
		program.MapBuilderPolicy("jclass_identity", progs...),
		program.MapBuilderPolicy("java_scopes", progs[2]),
	}
	return progs, maps, nil
}

type javaMarkerProbe struct{}

func init() {
	sensors.RegisterProbeType("java_marker", javaMarkerProbe{})
}

func (javaMarkerProbe) LoadProbe(args sensors.LoadProbeArgs) error {
	return program.LoadUprobeProgram(args.BPFDir, args.Load, args.Maps, args.Verbose)
}
