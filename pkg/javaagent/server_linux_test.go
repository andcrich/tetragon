// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

//go:build linux

package javaagent

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestTrustPolicyRequiresStartupEnrollment(t *testing.T) {
	pid := uint32(os.Getpid())
	startTicks, err := processStartTicks(int(pid))
	if err != nil {
		t.Fatal(err)
	}
	server := NewServer("", nil)
	const policyID = 91
	if err := server.SetPolicy(Policy{ID: policyID, Trust: &TrustBackend{}}); err != nil {
		t.Fatal(err)
	}
	if err := server.AllowProcess(policyID, pid, startTicks); !errors.Is(err, ErrTrustRequiresStartup) {
		t.Fatalf("late trust enrollment: got %v", err)
	}
	if len(server.authorized) != 0 {
		t.Fatal("late trust enrollment authorized the JVM")
	}

	key := processKey{pid: pid, startTicks: startTicks}
	server.startup[key] = struct{}{}
	if err := server.AllowProcess(policyID, pid, startTicks); err != nil {
		t.Fatalf("startup trust enrollment: %v", err)
	}
	if server.authorized[pid][policyID] != startTicks {
		t.Fatal("startup trust enrollment was not authorized")
	}
	server.RevokeProcess(policyID, pid, startTicks)
	server.sessions[&session{pid: pid, startTicks: startTicks}] = struct{}{}
	if err := server.AllowProcess(policyID, pid, startTicks); !errors.Is(err, ErrTrustRequiresStartup) {
		t.Fatalf("trust enrollment after startup session: got %v", err)
	}
	if len(server.authorized) != 0 {
		t.Fatal("trust enrollment after startup session authorized the JVM")
	}
}

func TestStartupSkipsJVMWithoutMatchingPolicy(t *testing.T) {
	for _, tc := range []struct {
		name   string
		policy *Policy
	}{
		{name: "no policy"},
		{name: "nonmatching executable", policy: &Policy{ID: 1, Name: "other-exe", Executables: []string{"/never/a/java"}}},
		{name: "nonmatching argument", policy: &Policy{ID: 2, Name: "other-arg", ArgsContains: []string{"never-present-java-policy-token"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "java.sock")
			server := NewServer(path, nil)
			if tc.policy != nil {
				if err := server.SetPolicy(*tc.policy); err != nil {
					t.Fatal(err)
				}
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			go func() { _ = server.Listen(ctx) }()
			readyCtx, cancelReady := context.WithTimeout(ctx, time.Second)
			defer cancelReady()
			if err := server.WaitReady(readyCtx); err != nil {
				t.Fatal(err)
			}
			conn, err := net.DialUnix("unixpacket", nil, &net.UnixAddr{Name: path, Net: "unixpacket"})
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			version := make([]byte, 6)
			binary.LittleEndian.PutUint32(version, ProtoVersion)
			hello, err := (Header{Type: MsgHello, Flags: HelloStartup}).Message(version)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := conn.Write(hello); err != nil {
				t.Fatal(err)
			}
			_ = conn.SetReadDeadline(time.Now().Add(time.Second))
			buf := make([]byte, MsgMaxSize)
			n, err := conn.Read(buf)
			if err != nil {
				t.Fatal(err)
			}
			h, payload, err := ParseMessage(buf[:n])
			if err != nil || h.Type != MsgStartSkip || len(payload) != 0 {
				t.Fatalf("expected startup skip, got header=%+v payload=%d error=%v", h, len(payload), err)
			}
			pid := uint32(os.Getpid())
			startTicks, err := processStartTicks(int(pid))
			if err != nil {
				t.Fatal(err)
			}
			if server.HasSession(pid, startTicks) {
				t.Fatal("unmatched JVM acquired a session")
			}
		})
	}
}

func TestTargetListener(t *testing.T) {
	pid := os.Getpid()
	startTicks, err := processStartTicks(pid)
	if err != nil {
		t.Fatal(err)
	}
	server := NewServer("", nil)
	targetPath, cleanup, err := server.ListenTarget(pid, startTicks)
	if err != nil {
		t.Fatal(err)
	}
	hostPath := filepath.Join("/proc", strconv.Itoa(pid), "root", targetPath)
	dir := filepath.Dir(hostPath)
	defer func() {
		_ = os.Chmod(dir, 0711)
		_ = os.Remove(dir)
	}()
	dirInfo, err := os.Lstat(dir)
	if err != nil {
		t.Fatal(err)
	}
	owner, ok := dirInfo.Sys().(*syscall.Stat_t)
	if !dirInfo.IsDir() || !ok || owner.Uid != uint32(os.Geteuid()) || dirInfo.Mode().Perm() != 0711 {
		t.Fatalf("unsafe target control directory: %v", dirInfo)
	}
	info, err := os.Lstat(hostPath)
	if err != nil || info.Mode()&os.ModeSocket == 0 {
		t.Fatalf("target listener is not a socket: info=%v err=%v", info, err)
	}
	conn, err := net.DialUnix("unixpacket", nil, &net.UnixAddr{Name: targetPath, Net: "unixpacket"})
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()
	cleanup()
	if _, err := os.Lstat(hostPath); !os.IsNotExist(err) {
		t.Fatalf("target listener was not removed: %v", err)
	}
	again, cleanupAgain, err := server.ListenTarget(pid, startTicks)
	if err != nil {
		t.Fatal(err)
	}
	if again != targetPath {
		t.Fatalf("reconnect path changed from %q to %q", targetPath, again)
	}
	cleanupAgain()
	if err := os.Chmod(dir, 0777); err != nil {
		t.Fatal(err)
	}
	if _, closeSocket, err := server.ListenTarget(pid, startTicks); err == nil {
		closeSocket()
		t.Fatal("accepted a writable control directory")
	}
}

func TestStartupWaitsForAuthorizationAndPolicy(t *testing.T) {
	path := filepath.Join(t.TempDir(), "java.sock")
	server := NewServer(path, nil)
	if err := server.SetPolicy(Policy{ID: 77, Name: "startup-test"}); err != nil {
		t.Fatal(err)
	}
	if err := server.SetPolicy(Policy{ID: 78, Name: "second-startup-policy"}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = server.Listen(ctx) }()
	readyCtx, cancelReady := context.WithTimeout(ctx, time.Second)
	defer cancelReady()
	for i := 0; i < 2; i++ {
		if err := server.WaitReady(readyCtx); err != nil {
			t.Fatalf("control socket readiness %d: %v", i, err)
		}
	}
	var conn *net.UnixConn
	var err error
	for i := 0; i < 100; i++ {
		conn, err = net.DialUnix("unixpacket", nil, &net.UnixAddr{Name: path, Net: "unixpacket"})
		if err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	version := make([]byte, 6)
	binary.LittleEndian.PutUint32(version, ProtoVersion)
	hello, err := (Header{Type: MsgHello, Flags: HelloStartup}).Message(version)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write(hello); err != nil {
		t.Fatal(err)
	}
	pid := uint32(os.Getpid())
	startTicks, err := processStartTicks(int(pid))
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 100 && !server.StartupPending(pid, startTicks); i++ {
		time.Sleep(10 * time.Millisecond)
	}
	if !server.StartupPending(pid, startTicks) {
		t.Fatal("startup connection was not registered")
	}
	if err := conn.SetReadDeadline(time.Now().Add(50 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Read(make([]byte, 16)); err == nil {
		t.Fatal("ring was sent before policy authorization")
	}
	if err := server.AllowProcess(77, pid, startTicks); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
	if _, err := conn.Read(make([]byte, 16)); err == nil {
		t.Fatal("ring was sent before the second matching policy was authorized")
	}
	if err := server.AllowProcess(78, pid, startTicks); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, MsgMaxSize)
	oob := make([]byte, unix.CmsgSpace(4))
	n, oobn, _, _, err := conn.ReadMsgUnix(buf, oob)
	if err != nil {
		t.Fatal(err)
	}
	h, _, err := ParseMessage(buf[:n])
	if err != nil || h.Type != MsgRing {
		t.Fatalf("expected ring handoff, got header=%+v error=%v", h, err)
	}
	msgs, err := unix.ParseSocketControlMessage(oob[:oobn])
	if err != nil {
		t.Fatal(err)
	}
	for _, msg := range msgs {
		fds, err := unix.ParseUnixRights(&msg)
		if err == nil {
			for _, fd := range fds {
				_ = unix.Close(fd)
			}
		}
	}
	for _, expected := range []uint16{MsgPolicyCommit, MsgPolicyCommit, MsgStartReady} {
		n, err := conn.Read(buf)
		if err != nil {
			t.Fatal(err)
		}
		h, _, err = ParseMessage(buf[:n])
		if err != nil || h.Type != expected {
			t.Fatalf("expected message %d, got %+v: %v", expected, h, err)
		}
		ack, err := (Header{Type: MsgAck, Seq: h.Seq}).Message(make([]byte, 12))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := conn.Write(ack); err != nil {
			t.Fatal(err)
		}
	}
	if !server.HasSession(pid, startTicks) {
		t.Fatal("authorized startup session was not active")
	}
	_ = conn.Close()
	for i := 0; i < 100 && server.HasSession(pid, startTicks); i++ {
		time.Sleep(10 * time.Millisecond)
	}
	if server.HasSession(pid, startTicks) {
		t.Fatal("closed startup session was not cleaned up")
	}
}

func TestStartupUnsupportedTrustKeepsOtherPolicy(t *testing.T) {
	path := filepath.Join(t.TempDir(), "java.sock")
	server := NewServer(path, nil)
	if err := server.SetPolicy(Policy{ID: 77, Name: "inventory"}); err != nil {
		t.Fatal(err)
	}
	if err := server.SetPolicy(Policy{ID: 78, Name: "unsupported-trust", Trust: &TrustBackend{}}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = server.Listen(ctx) }()
	readyCtx, cancelReady := context.WithTimeout(ctx, time.Second)
	defer cancelReady()
	if err := server.WaitReady(readyCtx); err != nil {
		t.Fatal(err)
	}
	conn, err := net.DialUnix("unixpacket", nil, &net.UnixAddr{Name: path, Net: "unixpacket"})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	version := make([]byte, 6)
	binary.LittleEndian.PutUint32(version, ProtoVersion)
	hello, err := (Header{Type: MsgHello, Flags: HelloStartup}).Message(version)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write(hello); err != nil {
		t.Fatal(err)
	}
	pid := uint32(os.Getpid())
	startTicks, err := processStartTicks(int(pid))
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(time.Second)
	for !server.StartupPending(pid, startTicks) && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if !server.StartupPending(pid, startTicks) {
		t.Fatal("startup connection was not registered")
	}
	server.mu.Lock()
	server.authorized[pid] = map[uint32]uint64{77: startTicks, 78: startTicks}
	server.mu.Unlock()
	if err := conn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, MsgMaxSize)
	oob := make([]byte, unix.CmsgSpace(4))
	n, oobn, _, _, err := conn.ReadMsgUnix(buf, oob)
	if err != nil {
		t.Fatal(err)
	}
	h, _, err := ParseMessage(buf[:n])
	if err != nil || h.Type != MsgRing {
		t.Fatalf("expected ring, got header=%+v error=%v", h, err)
	}
	msgs, err := unix.ParseSocketControlMessage(oob[:oobn])
	if err != nil {
		t.Fatal(err)
	}
	for _, msg := range msgs {
		fds, err := unix.ParseUnixRights(&msg)
		if err == nil {
			for _, fd := range fds {
				_ = unix.Close(fd)
			}
		}
	}
	var commits, removes []uint32
	for {
		n, err := conn.Read(buf)
		if err != nil {
			t.Fatal(err)
		}
		h, payload, err := ParseMessage(buf[:n])
		if err != nil {
			t.Fatal(err)
		}
		switch h.Type {
		case MsgPolicyCommit:
			commits = append(commits, binary.LittleEndian.Uint32(payload))
		case MsgPolicyRemove:
			removes = append(removes, binary.LittleEndian.Uint32(payload))
		case MsgStartReady:
			ack, err := (Header{Type: MsgAck, Seq: h.Seq}).Message(make([]byte, 12))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := conn.Write(ack); err != nil {
				t.Fatal(err)
			}
			if len(commits) != 2 || len(removes) != 1 || removes[0] != 78 {
				t.Fatalf("unexpected startup policy handoff: commits=%v removes=%v", commits, removes)
			}
			if !server.HasSession(pid, startTicks) {
				t.Fatal("unsupported trust closed the other Java policy session")
			}
			return
		default:
			t.Fatalf("unexpected startup command %d", h.Type)
		}
		ack, err := (Header{Type: MsgAck, Seq: h.Seq}).Message(make([]byte, 12))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := conn.Write(ack); err != nil {
			t.Fatal(err)
		}
	}
}

func TestStartupAgentWithRealJVM(t *testing.T) {
	java := os.Getenv("TG_TEST_JAVA")
	agent := os.Getenv("TG_TEST_JVM_AGENT")
	if java == "" || agent == "" {
		t.Skip("set TG_TEST_JAVA and TG_TEST_JVM_AGENT for the JDK startup test")
	}
	path := filepath.Join(t.TempDir(), "java.sock")
	server := NewServer(path, nil)
	if err := server.SetPolicy(Policy{ID: 99, Name: "real-jvm-startup"}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	go func() { _ = server.Listen(ctx) }()
	for i := 0; i < 100; i++ {
		if _, err := os.Stat(path); err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	cmd := exec.CommandContext(ctx, java, "-agentpath:"+agent+"="+path, "-version")
	var output strings.Builder
	cmd.Stdout = &output
	cmd.Stderr = &output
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
		t.Fatalf("JVM did not enter the startup handshake: %s", output.String())
	}
	if err := server.AllowProcess(99, pid, startTicks); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Wait(); err != nil {
		t.Fatalf("JVM failed after startup policy commit: %v\n%s", err, output.String())
	}
	if !strings.Contains(output.String(), "version \"") {
		t.Fatalf("unexpected JDK output: %s", output.String())
	}
}

func TestStartupSkipsRealJVMWithoutMatchingPolicy(t *testing.T) {
	java := os.Getenv("TG_TEST_JAVA")
	agent := os.Getenv("TG_TEST_JVM_AGENT")
	if java == "" || agent == "" {
		t.Skip("set TG_TEST_JAVA and TG_TEST_JVM_AGENT for the JDK startup test")
	}
	for _, tc := range []struct {
		name   string
		policy *Policy
	}{
		{name: "no policy"},
		{name: "unmatched policy", policy: &Policy{ID: 100, Name: "other", ArgsContains: []string{"never-present-java-policy-token"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "java.sock")
			server := NewServer(path, nil)
			if tc.policy != nil {
				if err := server.SetPolicy(*tc.policy); err != nil {
					t.Fatal(err)
				}
			}
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			go func() { _ = server.Listen(ctx) }()
			if err := server.WaitReady(ctx); err != nil {
				t.Fatal(err)
			}
			cmd := exec.CommandContext(ctx, java, "-agentpath:"+agent+"="+path, "-version")
			output, err := cmd.CombinedOutput()
			if err != nil || !strings.Contains(string(output), "version \"") {
				t.Fatalf("unmatched JVM did not start cleanly: %v\n%s", err, output)
			}
		})
	}
}

func TestStartupAgentWithoutControllerKeepsJVMRunning(t *testing.T) {
	java := os.Getenv("TG_TEST_JAVA")
	agent := os.Getenv("TG_TEST_JVM_AGENT")
	if java == "" || agent == "" {
		t.Skip("set TG_TEST_JAVA and TG_TEST_JVM_AGENT for the JDK startup test")
	}
	missing := filepath.Join(t.TempDir(), "missing-java.sock")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	output, err := exec.CommandContext(ctx, java,
		"-agentpath:"+agent+"="+missing, "-version").CombinedOutput()
	if err != nil || !strings.Contains(string(output), "version \"") {
		t.Fatalf("JVM stopped when its controller was missing: %v\n%s", err, output)
	}
}

func TestPatchClassVersionConflict(t *testing.T) {
	s := NewServer("/tmp/unused-java-patch-test.sock", nil)
	first := Policy{ID: 1, Name: "first", Patches: []Patch{{
		Class: "com/example/Handler", Versions: []uint8{17, 21},
	}}}
	if err := s.SetPolicy(first); err != nil {
		t.Fatal(err)
	}
	second := Policy{ID: 2, Name: "second", Patches: []Patch{{
		Class: "com/example/Handler", Versions: []uint8{21},
	}}}
	if err := s.SetPolicy(second); err == nil {
		t.Fatal("accepted overlapping class and Java feature version")
	}
	second.Patches[0].Versions = []uint8{25}
	if err := s.SetPolicy(second); err != nil {
		t.Fatalf("rejected disjoint Java feature version: %v", err)
	}
}

func TestPolicyIDReplacementRejected(t *testing.T) {
	s := NewServer("/tmp/unused-java-policy-id-test.sock", nil)
	if err := s.SetPolicy(Policy{ID: 7, Name: "first"}); err != nil {
		t.Fatal(err)
	}
	if err := s.SetPolicy(Policy{ID: 7, Name: "first", Patches: []Patch{{Class: "Example"}}}); err == nil ||
		!strings.Contains(err.Error(), "remove it before loading") {
		t.Fatalf("in-place policy replacement was not rejected: %v", err)
	}
}
