// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

//go:build linux

package java

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/cilium/tetragon/pkg/javaagent"
	"github.com/cilium/tetragon/pkg/option"
	"github.com/cilium/tetragon/pkg/sensors"
)

// TestLiveAttachKubernetes uses a real JVM in a lab Pod. The Pod must have
// writable, executable /tmp for the staged library and one-use socket; it
// does not mount the host Java control socket.
func TestLiveAttachKubernetes(t *testing.T) {
	pidText := os.Getenv("TG_TEST_JAVA_PID")
	if pidText == "" {
		t.Skip("set TG_TEST_JAVA_PID for the lab Kubernetes JVM")
	}
	pid, err := strconv.Atoi(pidText)
	require.NoError(t, err)
	agentPath := os.Getenv("TG_TEST_JVM_AGENT")
	socketPath := os.Getenv("TG_TEST_JAVA_SOCKET")
	token := os.Getenv("TG_TEST_JAVA_TOKEN")
	require.NotEmpty(t, agentPath)
	require.NotEmpty(t, socketPath)
	require.NotEmpty(t, token)

	target, err := readProcessIdentity(pid)
	require.NoError(t, err)
	executable, err := os.Readlink(filepath.Join("/proc", pidText, "exe"))
	require.NoError(t, err)
	require.False(t, startupAgentRequested(pid))
	mappedBefore := agentMapped(pid)
	reconnect := os.Getenv("TG_TEST_EXPECT_RECONNECT") == "1"
	if reconnect {
		require.True(t, mappedBefore, "the first controller must have attached the agent")
	} else {
		require.False(t, mappedBefore)
	}

	previousSocket := option.Config.JavaAgentSocketPath
	option.Config.JavaAgentSocketPath = socketPath
	t.Cleanup(func() { option.Config.JavaAgentSocketPath = previousSocket })
	server := ensureServer()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	require.NoError(t, server.WaitReady(ctx))
	policy := javaagent.Policy{ID: 0x4a415641, Name: "live-attach-lab", Inventory: true}
	require.NoError(t, server.SetPolicy(policy))
	t.Cleanup(func() { _ = server.RemovePolicy(policy.ID) })

	sensor := &javaSensor{
		Sensor:       &sensors.Sensor{Loaded: true},
		policy:       policy,
		agentPath:    agentPath,
		agentEnabled: true,
		executables:  map[string]struct{}{executable: {}},
		argsContain:  []string{token},
		active:       make(map[int]processIdentity),
		lastAttempt:  make(map[int]time.Time),
	}
	scanErr := sensor.scan()
	if want := os.Getenv("TG_TEST_EXPECT_ATTACH_ERROR"); want != "" {
		require.ErrorContains(t, scanErr, want)
		require.Empty(t, sensor.active)
		require.False(t, server.HasSession(uint32(pid), target.startTicks))
		require.False(t, agentMapped(pid))
	} else if reconnect {
		require.NoError(t, scanErr)
		require.Equal(t, target, sensor.active[pid])
		require.True(t, server.HasSession(uint32(pid), target.startTicks))
		require.True(t, agentMapped(pid))
	} else {
		require.NoError(t, scanErr)
		require.Equal(t, target, sensor.active[pid])
		require.True(t, server.HasSession(uint32(pid), target.startTicks))
		require.True(t, agentMapped(pid))
	}
	current, err := readProcessIdentity(pid)
	require.NoError(t, err, "the JVM must survive the attachment attempt")
	require.Equal(t, target.startTicks, current.startTicks)
	if scanErr != nil {
		t.Logf("expected Attach failure: %s", strings.TrimSpace(scanErr.Error()))
	}
}
