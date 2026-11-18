// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

//go:build linux

package javaagent

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// This opt-in test checks the native producer, shared ring, Go consumer, and
// inventory snapshot together against a real JVM. It needs a freshly built
// agent and a JDK 21 installation on the test host.
func TestClassInventoryFromRealJVM(t *testing.T) {
	agent := os.Getenv("TETRAGON_JVMTI_TEST_AGENT")
	javaHome := os.Getenv("TETRAGON_JAVA_TEST_HOME")
	if agent == "" || javaHome == "" {
		t.Skip("set TETRAGON_JVMTI_TEST_AGENT and TETRAGON_JAVA_TEST_HOME")
	}
	dir, err := os.MkdirTemp("", "tji-") // Keep the Unix socket path short.
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	source := []byte("public class InventoryProbe { public static void main(String[] args) throws Exception { Thread.sleep(20000); } }\n")
	require.NoError(t, os.WriteFile(filepath.Join(dir, "InventoryProbe.java"), source, 0600))
	javac := exec.Command(filepath.Join(javaHome, "bin", "javac"), "-d", dir, filepath.Join(dir, "InventoryProbe.java"))
	output, err := javac.CombinedOutput()
	require.NoError(t, err, string(output))

	socket := filepath.Join(dir, "java.sock")
	server := NewServer(socket, nil)
	require.NoError(t, server.SetPolicy(Policy{ID: 73, Name: "inventory-runtime", ArgsContains: []string{"InventoryProbe"}}))
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() { _ = server.Listen(ctx) }()
	ready, stopReady := context.WithTimeout(ctx, 3*time.Second)
	defer stopReady()
	require.NoError(t, server.WaitReady(ready))

	var stderr bytes.Buffer
	cmd := exec.Command(filepath.Join(javaHome, "bin", "java"), "-agentpath:"+agent+"="+socket, "-cp", dir, "InventoryProbe")
	cmd.Stderr = &stderr
	require.NoError(t, cmd.Start())
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	pid := uint32(cmd.Process.Pid)
	startTicks, err := processStartTicks(int(pid))
	require.NoError(t, err)
	deadline := time.Now().Add(8 * time.Second)
	for !server.StartupPending(pid, startTicks) && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	require.True(t, server.StartupPending(pid, startTicks), "JVM did not enter startup enrollment: %s", stderr.String())
	require.NoError(t, server.AllowProcess(73, pid, startTicks))
	for time.Now().Before(deadline) {
		for _, session := range server.ClassInventory() {
			if session.PID != pid || session.StartTicks != startTicks {
				continue
			}
			for _, class := range session.Classes {
				if class.Name == "InventoryProbe" && class.Published && class.ClassFileMajor == 65 && class.DigestAvailable {
					require.True(t, session.StartupCapture)
					require.NotEmpty(t, session.JVMVersion)
					return
				}
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("JDK 21 class definition missing from inventory: %s", stderr.String())
}
