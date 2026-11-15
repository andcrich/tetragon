// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

//go:build linux

package javaagent

import (
	"errors"
	"fmt"

	"github.com/cilium/ebpf"
)

// TrustBackend is a policy-scoped, bounded startup profile. The maps are
// created by the Java sensor, not by the agent. A CodeSource URL is only a
// claim; higher trust also needs the built-in loader, publication, an exact
// approved artifact, and a current read-only mount check.
type TrustBackend struct {
	Targets          *ebpf.Map
	Classes          *ebpf.Map
	TrustedArtifacts []string
}

type trustTargetKey struct {
	TGID      uint32
	Reserved  uint32
	ExecKtime uint64
}

type trustTargetValue struct {
	Armed    uint32
	Reserved uint32
}

type trustClassKey struct {
	TGID       uint32
	Reserved   uint32
	ExecKtime  uint64
	LoaderID   uint64
	Generation uint64
}

type trustClassValue struct {
	Trust    uint32
	Reserved uint32
}

const trustHigher = 2

type trustBinding struct {
	backend  *TrustBackend
	target   trustTargetKey
	promoted map[trustClassKey]struct{}
}

// prepareTrust runs only for a fresh startup connection after the marker and
// operation programs have loaded, before START_READY releases application
// threads. Missing execution identity is a hard enrollment failure.
func (c *session) prepareTrust(p Policy) error {
	if p.Trust == nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.startup || c.execKtime == 0 || c.pid == 0 || c.startTicks == 0 ||
		p.Trust.Targets == nil || p.Trust.Classes == nil ||
		processExecKtime(c.pid) != c.execKtime {
		return errors.New("Java trust enrollment lacks a fresh exact JVM execution")
	}
	if start, err := processStartTicks(int(c.pid)); err != nil || start != c.startTicks {
		return errors.New("Java trust enrollment process identity changed")
	}
	if c.trust == nil {
		c.trust = make(map[uint32]*trustBinding)
	}
	if _, exists := c.trust[p.ID]; exists {
		return fmt.Errorf("Java trust policy %d is already enrolled", p.ID)
	}
	key := trustTargetKey{TGID: c.pid, ExecKtime: c.execKtime}
	value := trustTargetValue{Armed: 1}
	if err := p.Trust.Targets.Update(&key, &value, ebpf.UpdateNoExist); err != nil {
		return fmt.Errorf("arm exact Java trust target: %w", err)
	}
	if start, err := processStartTicks(int(c.pid)); err != nil ||
		start != c.startTicks || processExecKtime(c.pid) != c.execKtime {
		_ = p.Trust.Targets.Delete(&key)
		return errors.New("Java trust enrollment process identity changed while arming")
	}
	c.trust[p.ID] = &trustBinding{
		backend: p.Trust, target: key,
		promoted: make(map[trustClassKey]struct{}),
	}
	return nil
}

// promoteTrust never uses a claimed URL by itself. Unknown and rejected
// sources remain absent from jtrust_classes and are lower at the LSM hook.
func (c *session) promoteTrust(def classDefinition) error {
	e := def.evidence
	if e.LoadKind != ClassLoadInitial || !e.DefinitionPublished ||
		e.SourceKind != ClassSourceURL ||
		e.SourceLoaderKind != ClassLoaderSystem || e.SourceURL == "" {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.trustPoison {
		return nil
	}
	for _, binding := range c.trust {
		approved := false
		for _, artifact := range binding.backend.TrustedArtifacts {
			if e.SourceURL == "file:"+artifact {
				approved = true
				break
			}
		}
		if !approved {
			continue
		}
		path, err := readOnlySourcePath(c.pid, c.startTicks,
			c.execKtime, e.SourceURL)
		if err != nil || path == "" {
			continue
		}
		key := trustClassKey{
			TGID: c.pid, ExecKtime: c.execKtime,
			LoaderID: e.Identity.LoaderID, Generation: e.Identity.Generation,
		}
		if _, exists := binding.promoted[key]; exists {
			continue
		}
		value := trustClassValue{Trust: trustHigher}
		if err := binding.backend.Classes.Update(&key, &value, ebpf.UpdateNoExist); err != nil {
			return fmt.Errorf("publish exact Java class trust: %w", err)
		}
		binding.promoted[key] = struct{}{}
	}
	return nil
}

// demoteTrust clears positive class decisions when the ring or control
// connection ends. The target remains armed, so unknown code stays lower.
func (c *session) demoteTrust() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.trustPoison = true
	c.demoteTrustLocked()
}

func (c *session) poisonTrust() {
	c.demoteTrust()
}

func (c *session) demoteTrustLocked() {
	for _, binding := range c.trust {
		for key := range binding.promoted {
			_ = binding.backend.Classes.Delete(&key)
			delete(binding.promoted, key)
		}
	}
}

func (c *session) removeTrust(id uint32) {
	c.mu.Lock()
	defer c.mu.Unlock()
	binding := c.trust[id]
	if binding == nil {
		return
	}
	for key := range binding.promoted {
		_ = binding.backend.Classes.Delete(&key)
	}
	_ = binding.backend.Targets.Delete(&binding.target)
	delete(c.trust, id)
}
