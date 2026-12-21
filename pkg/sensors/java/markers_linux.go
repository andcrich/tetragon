// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

//go:build linux

package java

import (
	"fmt"
	"path/filepath"
	"runtime"

	"github.com/cilium/ebpf/btf"

	"github.com/cilium/tetragon/pkg/config"
	"github.com/cilium/tetragon/pkg/option"
	"github.com/cilium/tetragon/pkg/sensors"
	"github.com/cilium/tetragon/pkg/sensors/base"
	"github.com/cilium/tetragon/pkg/sensors/program"
	"github.com/cilium/tetragon/pkg/tracingpolicy"
)

// These probes preserve kernel-owned process and task identity alongside the
// agent's class and method markers. They do not establish source backing.
func javaMarkerPrograms(policy tracingpolicy.TracingPolicy, source string) ([]*program.Program, []*program.Map, error) {
	if runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64" {
		return nil, nil, fmt.Errorf("Java class markers are unsupported on architecture %q", runtime.GOARCH)
	}
	if !config.EnableV61Progs() {
		return nil, nil, fmt.Errorf("Java class markers require the v6.1 BPF program set")
	}
	variants, err := nativeAgentVariants(source)
	if err != nil {
		return nil, nil, err
	}
	agents := []string{filepath.Join(filepath.Dir(optionSocketPath()), "tetragon-jvmti.so")}
	if len(variants) != 0 {
		agents = nil
		for _, variant := range variants {
			agents = append(agents, filepath.Join(filepath.Dir(optionSocketPath()), filepath.Base(variant)))
		}
	}
	type marker struct {
		object, section, programName, symbol string
	}
	markers := []marker{
		{"bpf_java_class_stage_v61.o", "uprobe/java_class_stage", "java_class_stage", "tg_java_class_bytes_transition"},
		{"bpf_java_class_stage_v61.o", "uprobe/java_class_published", "java_class_published", "tg_java_class_publication_transition"},
		{"bpf_java_method_scope_v61.o", "uprobe/java_method_scope", "java_method_scope", "tg_java_scope_transition"},
	}
	progs := make([]*program.Program, 0, len(markers)*len(agents))
	var scopeProgs []*program.Program
	for i, agent := range agents {
		for _, m := range markers {
			name := m.programName
			if len(agents) > 1 {
				name = fmt.Sprintf("%s_%d", name, i)
			}
			prog := program.Builder(
				filepath.Join(option.Config.HubbleLib, m.object),
				fmt.Sprintf("%s:%s", agent, m.symbol),
				m.section, name, "java_marker",
			).SetAttachData(&program.UprobeAttachData{
				Path: agent, Symbol: m.symbol,
			}).SetPolicy(policy.TpName())
			progs = append(progs, prog)
			if m.programName == "java_method_scope" {
				scopeProgs = append(scopeProgs, prog)
			}
		}
	}
	maps := []*program.Map{
		program.MapUserFrom(base.ExecveMap),
		program.MapBuilderPolicy("jclass_stage", progs...),
		program.MapBuilderPolicy("jclass_identity", progs...),
		program.MapBuilderPolicy("java_scopes", scopeProgs...),
	}
	return progs, maps, nil
}

// Trust probes share the marker maps. Rebind every marker program, including
// both libc implementations in a bundle, to the replacement map objects.
func bindJavaTrustMarkerMaps(maps []*program.Map, markers, shared []*program.Program) {
	all := append(append([]*program.Program(nil), markers...), shared...)
	scopes := make([]*program.Program, 0, len(markers)+len(shared))
	for _, marker := range markers {
		if marker.Label == "uprobe/java_method_scope" {
			scopes = append(scopes, marker)
		}
	}
	scopes = append(scopes, shared...)
	for i, m := range maps {
		switch m.Name {
		case "java_scopes":
			maps[i] = program.MapBuilderPolicy("java_scopes", scopes...)
		case "jclass_stage":
			maps[i] = program.MapBuilderPolicy("jclass_stage", all...)
		case "jclass_identity":
			maps[i] = program.MapBuilderPolicy("jclass_identity", all...)
		}
	}
}

// javaTrustForkPrograms carries lower-trust Java execution identity across a
// fork before the child reaches bprm_check_security. The task start time and
// policy-scoped map prevent PID reuse and policy unload from retaining tags.
func javaTrustForkPrograms(policy tracingpolicy.TracingPolicy) []*program.Program {
	object := filepath.Join(option.Config.HubbleLib, "bpf_java_trust_fork_v61.o")
	var progs []*program.Program
	for _, hook := range []struct{ section, name string }{
		{"tp_btf/sched_process_fork", "java_trust_fork"},
		{"tp_btf/sched_process_exit", "java_trust_exit"},
	} {
		progs = append(progs, program.Builder(
			object, hook.name, hook.section, hook.name,
			"java_trust_trace",
		).SetPolicy(policy.TpName()))
	}
	return progs
}

// javaSourceRolePrograms observes the data file behind a single staged read.
// Class publication joins this backing result to a JVM-reported source claim.
func javaSourceRolePrograms(policy tracingpolicy.TracingPolicy) ([]*program.Program, *program.Map, error) {
	kernel, err := btf.LoadKernelSpec()
	if err != nil {
		return nil, nil, fmt.Errorf("Java source kernel BTF: %w", err)
	}
	var extra []*btf.Spec
	var overlay *btf.Struct
	if err := kernel.TypeByName("ovl_fs", &overlay); err != nil {
		module, err := btf.LoadKernelModuleSpec("overlay")
		if err != nil {
			return nil, nil, fmt.Errorf("Java source OverlayFS BTF: %w", err)
		}
		extra = []*btf.Spec{module}
	}
	object := filepath.Join(option.Config.HubbleLib, "bpf_java_source_role_v61.o")
	type roleProbe struct {
		attach, section, name, kind string
	}
	var progs []*program.Program
	for _, hook := range []roleProbe{
		{"syscalls/sys_enter_pread64", "tracepoint/syscalls/sys_enter_pread64", "java_source_pread_enter", "java_source_role_tp"},
		{"vfs_read", "fentry/vfs_read", "java_source_vfs_read", "java_source_role_tracing"},
		{"backing_file_read_iter", "fexit/backing_file_read_iter", "java_source_backing_read", "java_source_role_tracing"},
		{"syscalls/sys_exit_pread64", "tracepoint/syscalls/sys_exit_pread64", "java_source_pread_exit", "java_source_role_tp"},
	} {
		prog := program.Builder(object, hook.attach, hook.section,
			hook.name, hook.kind).SetPolicy(policy.TpName())
		prog.KernelTypes = kernel
		prog.ExtraRelocationTargets = extra
		progs = append(progs, prog)
	}
	return progs, program.MapBuilderPolicy("java_source_reads", progs...), nil
}

type javaMarkerProbe struct{}
type javaTrustTraceProbe struct{}
type javaSourceRoleTraceProbe struct{}
type javaSourceRoleTracepointProbe struct{}

func init() {
	sensors.RegisterProbeType("java_marker", javaMarkerProbe{})
	sensors.RegisterProbeType("java_trust_trace", javaTrustTraceProbe{})
	sensors.RegisterProbeType("java_source_role_tracing", javaSourceRoleTraceProbe{})
	sensors.RegisterProbeType("java_source_role_tp", javaSourceRoleTracepointProbe{})
}

func (javaMarkerProbe) LoadProbe(args sensors.LoadProbeArgs) error {
	return program.LoadUprobeProgram(args.BPFDir, args.Load, args.Maps, args.Verbose)
}

func (javaTrustTraceProbe) LoadProbe(args sensors.LoadProbeArgs) error {
	return program.LoadTracingProgram(args.BPFDir, args.Load, args.Maps, args.Verbose)
}

func (javaSourceRoleTraceProbe) LoadProbe(args sensors.LoadProbeArgs) error {
	return program.LoadTracingProgram(args.BPFDir, args.Load, args.Maps, args.Verbose)
}

func (javaSourceRoleTracepointProbe) LoadProbe(args sensors.LoadProbeArgs) error {
	return program.LoadTracepointProgram(args.BPFDir, args.Load, args.Maps, args.Verbose)
}
