// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

package main

import (
	"context"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/containerd/nri/pkg/api"
)

func TestJavaAgentRuntimeAdjustment(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "tetragon-jvmti.so"), []byte("test"), 0555); err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("unix", filepath.Join(dir, "java.sock"))
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	p := &plugin{conf: &Install{JavaAgentNamespaces: "java-demo", JavaAgentHostDir: dir}}
	container := &api.Container{Env: []string{"OTHER=value", "JAVA_TOOL_OPTIONS=-Xmx64m"}}
	adjust := &api.ContainerAdjustment{}
	if err := p.addJavaAgent(adjust, &api.PodSandbox{Namespace: "other"}, container); err != nil {
		t.Fatal(err)
	}
	if len(adjust.Mounts) != 0 || len(adjust.Env) != 0 {
		t.Fatal("unselected namespace was modified")
	}
	if err := p.addJavaAgent(adjust, &api.PodSandbox{Namespace: "java-demo"}, container); err != nil {
		t.Fatal(err)
	}
	if len(adjust.Mounts) != 1 || adjust.Mounts[0].Source != dir ||
		len(adjust.Env) != 1 || adjust.Env[0].Key != "JAVA_TOOL_OPTIONS" ||
		!strings.HasPrefix(adjust.Env[0].Value, "-Xmx64m -agentpath:") {
		t.Fatalf("unexpected adjustment: mounts=%v env=%v", adjust.Mounts, adjust.Env)
	}
	option := "-agentpath:" + javaAgentContainerDir + "/tetragon-jvmti.so=" + javaAgentContainerDir + "/java.sock"
	alreadyConfigured := &api.Container{Env: []string{"JAVA_TOOL_OPTIONS=-Xmx64m " + option}}
	duplicate := &api.ContainerAdjustment{}
	if err := p.addJavaAgent(duplicate, &api.PodSandbox{Namespace: "java-demo"}, alreadyConfigured); err != nil {
		t.Fatal(err)
	}
	if len(duplicate.Mounts) != 1 || duplicate.Mounts[0].Source != dir || len(duplicate.Env) != 0 {
		t.Fatalf("existing Java option needs its mount without another option: mounts=%v env=%v", duplicate.Mounts, duplicate.Env)
	}
	if err := os.Remove(filepath.Join(dir, "tetragon-jvmti.so")); err != nil {
		t.Fatal(err)
	}
	if err := p.addJavaAgent(&api.ContainerAdjustment{}, &api.PodSandbox{Namespace: "java-demo"}, container); err == nil {
		t.Fatal("missing startup agent was accepted")
	}
}

func TestMissingJavaStartupResourceDoesNotRejectContainer(t *testing.T) {
	p := &plugin{
		conf: &Install{
			LocalBinary:         "/usr/bin/tetragon-oci-hook",
			JavaAgentNamespaces: "java-demo",
			JavaAgentHostDir:    t.TempDir(),
		},
		log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	adjust, updates, err := p.CreateContainer(context.Background(),
		&api.PodSandbox{Namespace: "java-demo"},
		&api.Container{Name: "app"})
	if err != nil || adjust == nil || len(updates) != 0 {
		t.Fatalf("container creation blocked by missing Java agent: adjustment=%v updates=%v error=%v",
			adjust, updates, err)
	}
	if len(adjust.Mounts) != 0 || len(adjust.Env) != 0 {
		t.Fatalf("partial Java startup adjustment: mounts=%v env=%v", adjust.Mounts, adjust.Env)
	}
}

func TestIncompleteJavaAgentBundleSkipsStartupOption(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"tetragon-jvmti.so", "tetragon-jvmti-glibc.so"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("test"), 0555); err != nil {
			t.Fatal(err)
		}
	}
	listener, err := net.Listen("unix", filepath.Join(dir, "java.sock"))
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	p := &plugin{conf: &Install{JavaAgentNamespaces: "java-demo", JavaAgentHostDir: dir}}
	adjust := &api.ContainerAdjustment{}
	err = p.addJavaAgent(adjust, &api.PodSandbox{Namespace: "java-demo"}, &api.Container{})
	if err == nil || len(adjust.Mounts) != 0 || len(adjust.Env) != 0 {
		t.Fatalf("incomplete Java bundle was injected: adjustment=%v error=%v", adjust, err)
	}
}

func TestBuiltBootstrapWithoutImplementationsSkipsStartupOption(t *testing.T) {
	source := os.Getenv("TG_TEST_JVM_AGENT")
	if source == "" {
		t.Skip("set TG_TEST_JVM_AGENT to a built bootstrap")
	}
	if !isJavaAgentBundleBootstrap(source) {
		t.Skip("the supplied agent is not a bundle bootstrap")
	}
	data, err := os.ReadFile(source)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "tetragon-jvmti.so"), data, 0555); err != nil {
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
	if err == nil || len(adjust.Mounts) != 0 || len(adjust.Env) != 0 {
		t.Fatalf("bootstrap without implementations was injected: adjustment=%v error=%v", adjust, err)
	}
}

func TestBuiltBootstrapBundleAllowsStartupOption(t *testing.T) {
	source := os.Getenv("TG_TEST_JVM_AGENT")
	if source == "" {
		t.Skip("set TG_TEST_JVM_AGENT to a built bootstrap")
	}
	if !isJavaAgentBundleBootstrap(source) {
		t.Skip("the supplied agent is not a bundle bootstrap")
	}
	dir := t.TempDir()
	for _, name := range []string{"tetragon-jvmti.so", "tetragon-jvmti-glibc.so", "tetragon-jvmti-musl.so"} {
		data, err := os.ReadFile(filepath.Join(filepath.Dir(source), name))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), data, 0555); err != nil {
			t.Fatal(err)
		}
	}
	listener, err := net.Listen("unix", filepath.Join(dir, "java.sock"))
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	p := &plugin{conf: &Install{JavaAgentNamespaces: "java-demo", JavaAgentHostDir: dir}}
	adjust := &api.ContainerAdjustment{}
	err = p.addJavaAgent(adjust, &api.PodSandbox{Namespace: "java-demo"}, &api.Container{})
	if err != nil || len(adjust.Mounts) != 1 || len(adjust.Env) != 1 {
		t.Fatalf("complete Java bundle was not injected: adjustment=%v error=%v", adjust, err)
	}
}
