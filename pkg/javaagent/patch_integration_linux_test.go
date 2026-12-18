// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

//go:build linux

package javaagent

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Run with TG_TEST_JAVA and TG_TEST_JVM_AGENT set to a JDK and this agent's
// freshly built .so. It exercises actual JVM acceptance of patched bytes.
func TestRealJVMPatch(t *testing.T) {
	java, agent := os.Getenv("TG_TEST_JAVA"), os.Getenv("TG_TEST_JVM_AGENT")
	if java == "" || agent == "" {
		t.Skip("set TG_TEST_JAVA and TG_TEST_JVM_AGENT for the JVMTI patch test")
	}
	javac := os.Getenv("TG_TEST_JAVAC")
	if javac == "" {
		javac = filepath.Join(filepath.Dir(java), "javac")
	}
	oldDir, oldBytes := compilePatchFixture(t, javac, "old")
	_, replacement := compilePatchFixture(t, javac, "new")
	feature := int32(binary.BigEndian.Uint16(replacement[6:8])) - 44
	oldDigest, replacementDigest := sha256.Sum256(oldBytes), sha256.Sum256(replacement)

	for _, tc := range []struct {
		name, match          string
		loaded, wrongVersion bool
	}{
		{"new class NotKnownGood", "NotKnownGood", false, false},
		{"loaded class KnownBad", "KnownBad", true, false},
		{"Java feature mismatch", "NotKnownGood", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			path := filepath.Join(t.TempDir(), "java.sock")
			server := NewServer(path, nil)
			selectedFeature := feature
			if tc.wrongVersion {
				selectedFeature++
			}
			patch, err := PatchFromPolicy(2, 0, "PatchTarget", tc.match,
				[]int32{selectedFeature}, []string{hex.EncodeToString(oldDigest[:])},
				[]string{hex.EncodeToString(replacementDigest[:])}, replacement)
			if tc.match == "NotKnownGood" {
				patch, err = PatchFromPolicy(2, 0, "PatchTarget", tc.match,
					[]int32{selectedFeature}, nil,
					[]string{hex.EncodeToString(replacementDigest[:])}, replacement)
			}
			if err != nil {
				t.Fatal(err)
			}
			patchPolicy := Policy{ID: 2, Name: "patch-test", Patches: []Patch{patch}}
			if tc.loaded {
				if err := server.SetPolicy(Policy{ID: 1, Name: "startup-anchor"}); err != nil {
					t.Fatal(err)
				}
			} else if err := server.SetPolicy(patchPolicy); err != nil {
				t.Fatal(err)
			}
			go func() { _ = server.Listen(ctx) }()
			if err := server.WaitReady(ctx); err != nil {
				t.Fatal(err)
			}
			args := []string{"-agentpath:" + agent + "=" + path, "-cp", oldDir, "PatchProbe"}
			if tc.loaded {
				args = append(args, "loaded")
			}
			cmd := exec.CommandContext(ctx, java, args...)
			stdout, err := cmd.StdoutPipe()
			if err != nil {
				t.Fatal(err)
			}
			stdin, err := cmd.StdinPipe()
			if err != nil {
				t.Fatal(err)
			}
			var stderr bytes.Buffer
			cmd.Stderr = &stderr
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			pid := uint32(cmd.Process.Pid)
			startTicks, err := processStartTicks(int(pid))
			if err != nil {
				t.Fatal(err)
			}
			for i := 0; i < 300 && !server.StartupPending(pid, startTicks); i++ {
				time.Sleep(10 * time.Millisecond)
			}
			if !server.StartupPending(pid, startTicks) {
				t.Fatalf("JVM never reached startup handshake: %s", stderr.String())
			}
			startupPolicy := uint32(2)
			if tc.loaded {
				startupPolicy = 1
			}
			if err := server.AllowProcess(startupPolicy, pid, startTicks); err != nil {
				t.Fatal(err)
			}
			scanner := bufio.NewScanner(stdout)
			if !scanner.Scan() {
				t.Fatalf("missing first result: %v %s", scanner.Err(), stderr.String())
			}
			if tc.loaded {
				if got := scanner.Text(); got != "old" {
					t.Fatalf("prepatch result = %q; stderr: %s", got, stderr.String())
				}
				if err := server.SetPolicy(patchPolicy); err != nil {
					t.Fatal(err)
				}
				if err := server.AllowProcess(2, pid, startTicks); err != nil {
					t.Fatal(err)
				}
				if _, err := stdin.Write([]byte{'\n'}); err != nil {
					t.Fatal(err)
				}
				if !scanner.Scan() {
					t.Fatalf("missing patched result: %v %s", scanner.Err(), stderr.String())
				}
			}
			want := "new"
			if tc.wrongVersion {
				want = "old"
			}
			if got := scanner.Text(); got != want {
				t.Fatalf("patched result = %q; stderr: %s", got, stderr.String())
			}
			if err := server.RemovePolicy(2); err != nil {
				t.Fatalf("remove patch policy: %v", err)
			}
			if _, err := stdin.Write([]byte{'\n'}); err != nil {
				t.Fatal(err)
			}
			if !scanner.Scan() {
				t.Fatalf("missing post-unload result: %v %s", scanner.Err(), stderr.String())
			}
			if got := scanner.Text(); got != want {
				t.Fatalf("post-unload result = %q, want %q; stderr: %s", got, want, stderr.String())
			}
			_ = stdin.Close()
			if err := cmd.Wait(); err != nil {
				t.Fatalf("JVM failed: %v %s", err, stderr.String())
			}
		})
	}
}

// TestRealJVMPatchReconnect keeps the JVM alive while replacing its control
// server. The second server must apply its policy to the already loaded class
// without loading another native agent or losing the original class bytes.
func TestRealJVMPatchReconnect(t *testing.T) {
	java, agent := os.Getenv("TG_TEST_JAVA"), os.Getenv("TG_TEST_JVM_AGENT")
	if java == "" || agent == "" {
		t.Skip("set TG_TEST_JAVA and TG_TEST_JVM_AGENT for the JVMTI patch test")
	}
	javac := os.Getenv("TG_TEST_JAVAC")
	if javac == "" {
		javac = filepath.Join(filepath.Dir(java), "javac")
	}
	oldDir, oldBytes := compilePatchFixture(t, javac, "old")
	_, firstBytes := compilePatchFixture(t, javac, "first")
	_, secondBytes := compilePatchFixture(t, javac, "second")
	feature := int32(binary.BigEndian.Uint16(firstBytes[6:8])) - 44
	oldDigest := sha256.Sum256(oldBytes)
	newPolicy := func(replacement []byte) Policy {
		t.Helper()
		digest := sha256.Sum256(replacement)
		patch, err := PatchFromPolicy(2, 0, "PatchTarget", "KnownBad",
			[]int32{feature}, []string{hex.EncodeToString(oldDigest[:])},
			[]string{hex.EncodeToString(digest[:])}, replacement)
		if err != nil {
			t.Fatal(err)
		}
		return Policy{ID: 2, Name: "patch-reconnect", Patches: []Patch{patch}}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	path := filepath.Join(t.TempDir(), "java.sock")
	first := NewServer(path, nil)
	if err := first.SetPolicy(newPolicy(firstBytes)); err != nil {
		t.Fatal(err)
	}
	firstCtx, stopFirst := context.WithCancel(ctx)
	defer stopFirst()
	firstDone := make(chan error, 1)
	go func() { firstDone <- first.Listen(firstCtx) }()
	if err := first.WaitReady(ctx); err != nil {
		t.Fatal(err)
	}

	cmd := exec.CommandContext(ctx, java, "-agentpath:"+agent+"="+path,
		"-cp", oldDir, "PatchProbe")
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer cmd.Process.Kill()
	pid := uint32(cmd.Process.Pid)
	startTicks, err := processStartTicks(int(pid))
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 300 && !first.StartupPending(pid, startTicks); i++ {
		time.Sleep(10 * time.Millisecond)
	}
	if !first.StartupPending(pid, startTicks) {
		t.Fatalf("JVM never reached startup handshake: %s", stderr.String())
	}
	if err := first.AllowProcess(2, pid, startTicks); err != nil {
		t.Fatal(err)
	}
	scanner := bufio.NewScanner(stdout)
	if !scanner.Scan() || scanner.Text() != "first" {
		t.Fatalf("first replacement: result=%q err=%v stderr=%s",
			scanner.Text(), scanner.Err(), stderr.String())
	}

	first.mu.Lock()
	var firstSession *session
	for candidate := range first.sessions {
		if candidate.pid == pid && candidate.startTicks == startTicks {
			firstSession = candidate
			break
		}
	}
	first.mu.Unlock()
	if firstSession == nil {
		t.Fatal("first controller has no JVM session")
	}
	stopFirst()
	if err := <-firstDone; err != nil {
		t.Fatal(err)
	}
	if err := firstSession.conn.Close(); err != nil {
		t.Fatal(err)
	}
	for first.HasSession(pid, startTicks) {
		if ctx.Err() != nil {
			t.Fatalf("first controller did not release its JVM session: %s", stderr.String())
		}
		time.Sleep(20 * time.Millisecond)
	}

	second := NewServer(path, nil)
	if err := second.SetPolicy(newPolicy(secondBytes)); err != nil {
		t.Fatal(err)
	}
	secondCtx, stopSecond := context.WithCancel(ctx)
	defer stopSecond()
	secondDone := make(chan error, 1)
	go func() { secondDone <- second.Listen(secondCtx) }()
	if err := second.WaitReady(ctx); err != nil {
		t.Fatal(err)
	}
	if err := second.AllowProcess(2, pid, startTicks); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(20 * time.Second)
	for {
		second.mu.Lock()
		var current *session
		for candidate := range second.sessions {
			if candidate.pid == pid && candidate.startTicks == startTicks {
				current = candidate
				break
			}
		}
		second.mu.Unlock()
		if current != nil && current.mu.TryLock() {
			applied := current.applied[2]
			current.mu.Unlock()
			if applied {
				break
			}
		}
		if time.Now().After(deadline) || ctx.Err() != nil {
			second.mu.Lock()
			sessionCount := len(second.sessions)
			second.mu.Unlock()
			threads, _ := exec.Command("ps", "-L", "-o", "tid,stat,wchan:24,comm",
				"-p", strconv.Itoa(int(pid))).CombinedOutput()
			_, socketErr := os.Stat(path)
			t.Fatalf("replacement controller did not apply its policy: sessions=%d socket=%v\nthreads:\n%s\nstderr:\n%s",
				sessionCount, socketErr, threads, stderr.String())
		}
		time.Sleep(20 * time.Millisecond)
	}
	if _, err := stdin.Write([]byte{'\n'}); err != nil {
		t.Fatal(err)
	}
	if !scanner.Scan() || scanner.Text() != "second" {
		t.Fatalf("replacement after reconnect: result=%q err=%v stderr=%s",
			scanner.Text(), scanner.Err(), stderr.String())
	}
	_ = stdin.Close()
	if err := cmd.Wait(); err != nil {
		t.Fatalf("JVM failed: %v %s", err, stderr.String())
	}
	stopSecond()
	if err := <-secondDone; err != nil {
		t.Fatal(err)
	}
}

func compilePatchFixture(t *testing.T, javac, value string) (string, []byte) {
	t.Helper()
	dir := t.TempDir()
	source := filepath.Join(dir, "PatchTarget.java")
	code := fmt.Sprintf("public class PatchTarget { public static String value() { return %q; } }", value)
	if err := os.WriteFile(source, []byte(code), 0600); err != nil {
		t.Fatal(err)
	}
	if output, err := exec.Command(javac, "-d", dir, source).CombinedOutput(); err != nil {
		t.Fatalf("compile patch target: %v %s", err, output)
	}
	if value == "old" {
		probe := filepath.Join(dir, "PatchProbe.java")
		code := strings.Join([]string{
			"public class PatchProbe {",
			"  public static void main(String[] args) throws Exception {",
			"    if (args.length != 0) {",
			"      System.out.println(PatchTarget.value());",
			"      System.in.read();",
			"    }",
			"    System.out.println(PatchTarget.value());",
			"    System.in.read();",
			"    System.out.println(PatchTarget.value());",
			"  }",
			"}",
		}, "\n")
		if err := os.WriteFile(probe, []byte(code), 0600); err != nil {
			t.Fatal(err)
		}
		if output, err := exec.Command(javac, "-cp", dir, "-d", dir, probe).CombinedOutput(); err != nil {
			t.Fatalf("compile patch probe: %v %s", err, output)
		}
	}
	classFile, err := os.ReadFile(filepath.Join(dir, "PatchTarget.class"))
	if err != nil {
		t.Fatal(err)
	}
	return dir, classFile
}
