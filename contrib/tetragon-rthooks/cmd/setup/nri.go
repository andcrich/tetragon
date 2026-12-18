// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon
package main

import (
	"context"
	"debug/elf"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/containerd/nri/pkg/api"
	"github.com/containerd/nri/pkg/stub"
)

type plugin struct {
	stub stub.Stub
	log  *slog.Logger
	conf *Install
}

func (p *plugin) CreateContainer(
	_ context.Context,
	pod *api.PodSandbox,
	container *api.Container,
) (*api.ContainerAdjustment, []*api.ContainerUpdate, error) {
	binBaseName := path.Base(p.conf.LocalBinary)

	binFname := filepath.Join(p.conf.HostInstallDir, binBaseName)
	logFname := filepath.Join(p.conf.HostInstallDir, logBaseName)

	getArgs := func(stage string) []string {
		args := []string{binBaseName, stage, "--log-fname", logFname}
		args = append(args, p.conf.HookArgs.Args...)
		return args
	}

	adjust := &api.ContainerAdjustment{}
	hooks := api.Hooks{
		CreateRuntime: []*api.Hook{
			&api.Hook{
				Path:    binFname,
				Args:    getArgs("createRuntime"),
				Env:     nil,
				Timeout: nil,
			},
		},
	}
	adjust.AddHooks(&hooks)
	if err := p.addJavaAgent(adjust, pod, container); err != nil {
		p.log.Error("Skipped Java startup agent adjustment", "name", container.Name,
			"namespace", pod.Namespace, "error", err)
	}
	p.log.Info("Added tetragon-oci-hook to container", "name", container.Name, "id", container.Id)
	return adjust, nil, nil
}

const javaAgentContainerDir = "/run/tetragon-java"

func (p *plugin) addJavaAgent(adjust *api.ContainerAdjustment, pod *api.PodSandbox, container *api.Container) error {
	if pod == nil || container == nil || p.conf.JavaAgentNamespaces == "" {
		return nil
	}
	selected := false
	for _, namespace := range strings.Split(p.conf.JavaAgentNamespaces, ",") {
		if strings.TrimSpace(namespace) == pod.Namespace {
			selected = true
			break
		}
	}
	if !selected {
		return nil
	}
	if !filepath.IsAbs(p.conf.JavaAgentHostDir) {
		return fmt.Errorf("Java agent host directory must be absolute")
	}
	noexec, err := javaAgentFilesystemNoexec(p.conf.JavaAgentHostDir)
	if err != nil {
		return fmt.Errorf("inspect Java agent filesystem: %w", err)
	}
	if noexec {
		return fmt.Errorf("Java agent filesystem is mounted noexec")
	}
	for _, name := range []string{"tetragon-jvmti.so", "java.sock"} {
		info, err := os.Stat(filepath.Join(p.conf.JavaAgentHostDir, name))
		if err != nil {
			return fmt.Errorf("Java agent startup resource %s unavailable: %w", name, err)
		}
		if (name == "java.sock" && info.Mode()&os.ModeSocket == 0) ||
			(name != "java.sock" && !info.Mode().IsRegular()) {
			return fmt.Errorf("Java agent startup resource %s has the wrong file type", name)
		}
	}
	// The packaged bootstrap selects one of these sibling libraries in the
	// target JVM. Reject a partial bundle before adding JAVA_TOOL_OPTIONS.
	glibcPath := filepath.Join(p.conf.JavaAgentHostDir, "tetragon-jvmti-glibc.so")
	muslPath := filepath.Join(p.conf.JavaAgentHostDir, "tetragon-jvmti-musl.so")
	_, glibcErr := os.Stat(glibcPath)
	_, muslErr := os.Stat(muslPath)
	if glibcErr != nil && !errors.Is(glibcErr, os.ErrNotExist) {
		return fmt.Errorf("inspect Java agent implementation %s: %w", glibcPath, glibcErr)
	}
	if muslErr != nil && !errors.Is(muslErr, os.ErrNotExist) {
		return fmt.Errorf("inspect Java agent implementation %s: %w", muslPath, muslErr)
	}
	if glibcErr == nil || muslErr == nil || isJavaAgentBundleBootstrap(filepath.Join(p.conf.JavaAgentHostDir, "tetragon-jvmti.so")) {
		for _, path := range []string{glibcPath, muslPath} {
			info, err := os.Stat(path)
			if err != nil {
				return fmt.Errorf("Java agent implementation %s unavailable: %w", path, err)
			}
			if !info.Mode().IsRegular() {
				return fmt.Errorf("Java agent implementation %s has the wrong file type", path)
			}
		}
	}
	option := "-agentpath:" + javaAgentContainerDir + "/tetragon-jvmti.so=" + javaAgentContainerDir + "/java.sock"
	current := ""
	for _, env := range container.Env {
		if value, ok := strings.CutPrefix(env, "JAVA_TOOL_OPTIONS="); ok {
			current = value
			break
		}
	}
	adjust.AddMount(&api.Mount{
		Destination: javaAgentContainerDir,
		Type:        "bind",
		Source:      p.conf.JavaAgentHostDir,
		Options:     []string{"rbind", "ro"},
	})
	if !strings.Contains(current, option) {
		adjust.AddEnv("JAVA_TOOL_OPTIONS", strings.TrimSpace(current+" "+option))
	}
	return nil
}

func isJavaAgentBundleBootstrap(path string) bool {
	file, err := elf.Open(path)
	if err != nil {
		return false
	}
	defer file.Close()
	symbols, err := file.DynamicSymbols()
	if err != nil {
		return false
	}
	for _, symbol := range symbols {
		if symbol.Name == "tg_java_bundle_version" {
			return true
		}
	}
	return false
}

func (i *Install) nriHookStart(log *slog.Logger) {
	if !i.Daemonize {
		log.Error("NRI hook setup needs to be daemonized")
		os.Exit(1)
	}

	// copy the binary to the host
	i.copyBinary(log)

	p := &plugin{
		log:  log,
		conf: i,
	}
	opts := []stub.Option{
		stub.WithPluginName(i.NriHook.Name),
		stub.WithPluginIdx(i.NriHook.Index),
	}
	var err error
	if p.stub, err = stub.New(p, opts...); err != nil {
		log.Error("failed to create plugin stub", "error", err)
		os.Exit(1)
	}

	ctx := context.Background()
	err = p.stub.Run(ctx)
	if err != nil {
		log.Error("plugin exited with error", "error", err)
		os.Exit(1)
	}
}
