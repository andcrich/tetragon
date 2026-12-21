// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

//go:build linux

package java

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	api "github.com/cilium/tetragon/pkg/k8s/apis/cilium.io/v1alpha1"
	"github.com/cilium/tetragon/pkg/option"
	"github.com/cilium/tetragon/pkg/policyfilter"
	"github.com/cilium/tetragon/pkg/sensors"
)

func TestPolicyHandlerValidatesPatches(t *testing.T) {
	policy := &api.TracingPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "patch-policy"},
		Spec: api.TracingPolicySpec{
			Java: &api.JavaSpec{
				Patches: []api.JavaPatch{{
					Class:     "com/example/Foo",
					ClassFile: []byte{0xca, 0xfe, 0xba, 0xbe},
				}},
			},
		},
	}
	_, err := (policyHandler{}).PolicyHandler(policy, policyfilter.NoFilterID)
	require.ErrorContains(t, err, "javaFeatureVersions")
}

func TestPolicyHandlerRejectsTrustWithoutRestrictions(t *testing.T) {
	previous := option.Config.JavaClassTrustExperimental
	option.Config.JavaClassTrustExperimental = true
	t.Cleanup(func() { option.Config.JavaClassTrustExperimental = previous })
	policy := &api.TracingPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "trust-policy"},
		Spec: api.TracingPolicySpec{Java: &api.JavaSpec{
			Trust: &api.JavaTrust{},
		}},
	}
	_, err := (policyHandler{}).PolicyHandler(policy, policyfilter.NoFilterID)
	require.ErrorContains(t, err, "requires at least one restricted operation")
}

func TestPolicyHandlerRequiresExperimentalTrustOptIn(t *testing.T) {
	previous := option.Config.JavaClassTrustExperimental
	option.Config.JavaClassTrustExperimental = false
	t.Cleanup(func() { option.Config.JavaClassTrustExperimental = previous })
	policy := &api.TracingPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "trust-policy"},
		Spec: api.TracingPolicySpec{Java: &api.JavaSpec{
			Trust: &api.JavaTrust{},
		}},
	}
	_, err := (policyHandler{}).PolicyHandler(policy, policyfilter.NoFilterID)
	require.ErrorContains(t, err, "--java-class-trust-experimental")
}

func TestInventoryOnlyPolicyLoadsWithoutBPFPrograms(t *testing.T) {
	previousProcFS, previousAgent := option.Config.ProcFS, option.Config.JavaAgentPath
	option.Config.ProcFS = "/proc"
	option.Config.JavaAgentPath = filepath.Join(t.TempDir(), "tetragon-jvmti.so")
	t.Cleanup(func() {
		option.Config.ProcFS, option.Config.JavaAgentPath = previousProcFS, previousAgent
	})
	require.NoError(t, os.WriteFile(option.Config.JavaAgentPath, []byte("agent fixture"), 0555))
	policy := &api.TracingPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "inventory-only"},
		Spec:       api.TracingPolicySpec{Java: &api.JavaSpec{Inventory: true}},
	}
	result, err := (policyHandler{}).PolicyHandler(policy, policyfilter.NoFilterID)
	require.NoError(t, err)
	sensor, ok := result.(*javaSensor)
	require.True(t, ok)
	require.True(t, sensor.agentEnabled)
	require.True(t, sensor.policy.Inventory)
	require.Empty(t, sensor.Progs)
	require.Empty(t, sensor.Maps)
	require.Empty(t, sensor.policy.Hooks)
}

func TestJavaPolicyRejectsPrivatePIDNamespace(t *testing.T) {
	hostProc := t.TempDir()
	nsDir := filepath.Join(hostProc, "1", "ns")
	require.NoError(t, os.MkdirAll(nsDir, 0700))
	require.NoError(t, os.Symlink("pid:[0]", filepath.Join(nsDir, "pid")))
	previous := option.Config.ProcFS
	option.Config.ProcFS = hostProc
	t.Cleanup(func() { option.Config.ProcFS = previous })

	policy := &api.TracingPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "java-private-pid"},
		Spec: api.TracingPolicySpec{Java: &api.JavaSpec{
			Hooks: []api.JavaHook{{Class: "Example"}},
		}},
	}
	_, err := (policyHandler{}).PolicyHandler(policy, policyfilter.NoFilterID)
	require.ErrorContains(t, err, "requires the host PID namespace")
}

func TestContainsArgs(t *testing.T) {
	cmdline := []byte("java\x00-orders-service.jar\x00--port=8080\x00")
	require.True(t, containsArgs(cmdline, []string{"orders", "port=8080"}))
	require.False(t, containsArgs(cmdline, []string{"orders", "missing"}))
	require.True(t, containsArgs(cmdline, nil))
}

func TestStartupAgentDetection(t *testing.T) {
	require.True(t, hasStartupAgentOption([]byte("PATH=/usr/bin\x00JAVA_TOOL_OPTIONS=-Xmx64m -agentpath:/run/tetragon-java/tetragon-jvmti.so=/run/tetragon-java/java.sock\x00")))
	require.False(t, hasStartupAgentOption([]byte("JAVA_TOOL_OPTIONS=-Xmx64m\x00OTHER=-agentpath:/run/tetragon-java/tetragon-jvmti.so=/run/tetragon-java/java.sock\x00")))
	require.False(t, hasStartupAgentOption([]byte("JAVA_TOOL_OPTIONS=-Xmx64m\x00")))
	require.True(t, hasAgentMapping([]byte("7f00-7f10 r-xp 0000 00:01 1 /run/tetragon-java/tetragon-jvmti.so\n")))
	require.True(t, hasAgentMapping([]byte("7f00-7f10 r-xp 0000 00:01 1 /tmp/.tetragon-jvmti-1234.so (deleted)\n")))
	require.False(t, hasAgentMapping([]byte("7f00-7f10 r--p 0000 00:01 1 /tmp/.tetragon-jvmti-1234.so (deleted)\n")))
	require.False(t, hasAgentMapping([]byte("7f00-7f10 r-xp 0000 00:01 1 /opt/java/lib/server/libjvm.so\n")))
}

func TestTrustCoverageGapGraceAndConfirmation(t *testing.T) {
	sensor := &javaSensor{Sensor: &sensors.Sensor{Policy: "trust-test"}}
	target := processIdentity{pid: 12345, startTicks: 7}
	sensor.noteTrustCoverageGap(target, false)
	require.False(t, sensor.trustGaps[target].reported,
		"a JVM still entering Agent_OnLoad must have time to connect")
	sensor.noteTrustCoverageGap(target, true)
	require.True(t, sensor.trustGaps[target].reported,
		"a live session without startup enrollment has lost provenance")

	later := processIdentity{pid: 12346, startTicks: 8}
	sensor.noteTrustCoverageGap(later, false)
	gap := sensor.trustGaps[later]
	gap.since = time.Now().Add(-retryInterval)
	sensor.trustGaps[later] = gap
	sensor.noteTrustCoverageGap(later, false)
	require.True(t, sensor.trustGaps[later].reported,
		"a JVM without startup enrollment must report lost coverage")
}

func TestJavaSensorUnloadUnloadsEmbeddedSensor(t *testing.T) {
	base := &sensors.Sensor{
		Name:            "java-test",
		BpfDir:          t.TempDir(),
		Loaded:          true,
		NoHooksAttached: true,
	}
	sensor := &javaSensor{
		Sensor: base,
		stop:   make(chan struct{}),
		done:   make(chan struct{}),
	}
	close(sensor.done)

	err := sensor.unload(func(uint32) error {
		require.True(t, base.Loaded, "embedded sensor must stay loaded until its Unload runs")
		return nil
	})
	require.NoError(t, err)
	require.False(t, base.Loaded, "embedded sensor Unload should clear Loaded")
}

func TestJavaSensorUnloadReleasesAttachmentReferences(t *testing.T) {
	shared := processIdentity{pid: 100001001, startTicks: 17}
	sole := processIdentity{pid: 100001002, startTicks: 18}
	attachedMu.Lock()
	attachedVMs[shared] = 2
	attachedVMs[sole] = 1
	attachedMu.Unlock()
	defer func() {
		attachedMu.Lock()
		delete(attachedVMs, shared)
		delete(attachedVMs, sole)
		attachedMu.Unlock()
	}()

	base := &sensors.Sensor{
		Name:            "java-test",
		BpfDir:          t.TempDir(),
		Loaded:          true,
		NoHooksAttached: true,
	}
	sensor := &javaSensor{
		Sensor:       base,
		agentEnabled: true,
		active:       map[int]processIdentity{shared.pid: shared, sole.pid: sole},
		lastAttempt:  map[int]time.Time{shared.pid: time.Now()},
		stop:         make(chan struct{}),
		done:         make(chan struct{}),
	}
	close(sensor.done)

	err := sensor.unload(func(uint32) error {
		attachedMu.Lock()
		defer attachedMu.Unlock()
		require.Equal(t, 2, attachedVMs[shared])
		require.Equal(t, 1, attachedVMs[sole])
		return nil
	})
	require.NoError(t, err)
	attachedMu.Lock()
	sharedRefs := attachedVMs[shared]
	_, solePresent := attachedVMs[sole]
	attachedMu.Unlock()
	require.Equal(t, 1, sharedRefs)
	require.False(t, solePresent)
	require.Empty(t, sensor.active)
	require.Empty(t, sensor.lastAttempt)
}

func TestStageAgentFileUsesNewInode(t *testing.T) {
	dir := t.TempDir()
	stale := filepath.Join(dir, ".tetragon-jvmti-stale.so")
	require.NoError(t, os.WriteFile(stale, []byte("existing library"), 0600))
	first, err := stageAgentFile(dir, []byte("new library"))
	require.NoError(t, err)
	second, err := stageAgentFile(dir, []byte("new library"))
	require.NoError(t, err)
	require.NotEqual(t, first, second)
	require.NotEqual(t, stale, first)
	got, err := os.ReadFile(stale)
	require.NoError(t, err)
	require.Equal(t, "existing library", string(got))
	got, err = os.ReadFile(first)
	require.NoError(t, err)
	require.Equal(t, "new library", string(got))
}
