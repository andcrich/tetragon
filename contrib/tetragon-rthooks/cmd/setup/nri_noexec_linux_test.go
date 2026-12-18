// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

//go:build linux

package main

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/containerd/nri/pkg/api"
)

func TestNoexecJavaAgentDirectoryIsSkipped(t *testing.T) {
	noexec, err := javaAgentFilesystemNoexec("/dev/shm")
	if err != nil || !noexec {
		t.Skip("no writable noexec filesystem available")
	}
	dir, err := os.MkdirTemp("/dev/shm", "tetragon-java-agent-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	if err := os.WriteFile(filepath.Join(dir, "tetragon-jvmti.so"), []byte("test"), 0555); err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("unix", filepath.Join(dir, "java.sock"))
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	p := &plugin{conf: &Install{JavaAgentNamespaces: "java-demo", JavaAgentHostDir: dir}}
	adjust := &api.ContainerAdjustment{}
	err = p.addJavaAgent(adjust, &api.PodSandbox{Namespace: "java-demo"}, &api.Container{})
	if err == nil || !strings.Contains(err.Error(), "noexec") {
		t.Fatalf("noexec Java agent directory was accepted: %v", err)
	}
	if len(adjust.Mounts) != 0 || len(adjust.Env) != 0 {
		t.Fatalf("partial noexec adjustment: mounts=%v env=%v", adjust.Mounts, adjust.Env)
	}
}
