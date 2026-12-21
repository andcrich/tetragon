// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

//go:build linux

package javaagent

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/fnv"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"github.com/cilium/ebpf"
	"github.com/cilium/tetragon/pkg/bpf"
	"github.com/cilium/tetragon/pkg/logger"
	"github.com/cilium/tetragon/pkg/sensors/exec/execvemap"
	"golang.org/x/sys/unix"
)

// EventSink receives decoded method-entry records. PID is authenticated from
// SO_PEERCRED; it is never accepted from agent-provided record data.
type EventSink func(
	pid, tid uint32,
	ktime, methodID uint64,
	className, methodName, descriptor, policyName, message string,
	tags []string,
)

type Policy struct {
	ID           uint32
	Name         string
	Inventory    bool
	Hooks        []Hook
	Patches      []Patch
	Meta         map[uint32]HookMetadata
	Executables  []string
	ArgsContains []string
	Trust        *TrustBackend
}

type HookMetadata struct {
	Message string
	Tags    []string
}

type Server struct {
	path       string
	sink       EventSink
	classSink  ClassEventSink
	updateMu   sync.Mutex
	mu         sync.Mutex
	policies   map[uint32]Policy
	sessions   map[*session]struct{}
	authorized map[uint32]map[uint32]uint64 // pid -> policy id -> process start ticks
	startup    map[processKey]struct{}
	listener   net.Listener
	ready      chan struct{}
	readyErr   error
	readyOnce  sync.Once
}

type processKey struct {
	pid        uint32
	startTicks uint64
}

// ErrTrustRequiresStartup means class-origin evidence was not collected from
// the beginning of this JVM execution. Restart the JVM with startup injection
// to enroll a trust policy.
var ErrTrustRequiresStartup = errors.New("Java trust coverage lost; restart JVM with startup injection")

type session struct {
	server             *Server
	conn               *net.UnixConn
	pid                uint32
	startTicks         uint64
	execKtime          uint64
	jvmVersion         string
	startup            bool
	gcEvents           bool
	classExportDropped atomic.Uint64 // observer queue loss for this JVM session
	ring               *Ring
	mu                 sync.Mutex
	classMu            sync.RWMutex // protects classes from inventory readers
	seq                uint32
	methods            map[uint64]methodDefinition
	classes            map[uint64]classDefinition // definition generation -> unproven evidence
	trustPending       map[uint64]time.Time       // bounded retry after native define returns
	applied            map[uint32]bool
	trust              map[uint32]*trustBinding
	trustPoison        bool
}

const maxClassDefinitions = 65536

type methodDefinition struct {
	key, loaderID, generation uint64
	policyID, hookID          uint32
	// This records when bytes were observed, not where they came from.
	loadKind                          uint16
	className, methodName, descriptor string
}

type classDefinition struct {
	name           string
	callbackLen    uint32
	classFileMinor uint16
	classFileMajor uint16
	evidence       ClassEvidence
}

func NewServer(path string, sink EventSink) *Server {
	return &Server{
		path:       path,
		sink:       sink,
		policies:   make(map[uint32]Policy),
		sessions:   make(map[*session]struct{}),
		authorized: make(map[uint32]map[uint32]uint64),
		startup:    make(map[processKey]struct{}),
		ready:      make(chan struct{}),
	}
}

// WaitReady waits until the control socket is bound and accessible to new JVMs.
func (s *Server) WaitReady(ctx context.Context) error {
	select {
	case <-s.ready:
		return s.readyErr
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (s *Server) signalReady(err error) {
	s.readyOnce.Do(func() {
		s.readyErr = err
		close(s.ready)
	})
}

// StartupPending identifies a JVM whose Agent_OnLoad is waiting for policy
// enrollment. The peer PID and process start time are read from the kernel.
func (s *Server) StartupPending(pid uint32, startTicks uint64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.startup[processKey{pid: pid, startTicks: startTicks}]
	return ok
}

func (s *Server) HasSession(pid uint32, startTicks uint64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for c := range s.sessions {
		if c.pid == pid && c.startTicks == startTicks {
			return true
		}
	}
	return false
}

// AllowProcess authorizes the given policy to attach one process identity to
// the control socket. The PID alone is insufficient because Linux reuses it.
func (s *Server) AllowProcess(policyID, pid uint32, startTicks uint64) error {
	s.updateMu.Lock()
	defer s.updateMu.Unlock()
	s.mu.Lock()
	policy, havePolicy := s.policies[policyID]
	var attached *session
	for c := range s.sessions {
		if c.pid == pid && c.startTicks == startTicks {
			attached = c
			break
		}
	}
	if havePolicy && policy.Trust != nil {
		_, startup := s.startup[processKey{pid: pid, startTicks: startTicks}]
		if !startup || attached != nil {
			s.mu.Unlock()
			return ErrTrustRequiresStartup
		}
	}
	if s.authorized[pid] == nil {
		s.authorized[pid] = make(map[uint32]uint64)
	}
	s.authorized[pid][policyID] = startTicks
	s.mu.Unlock()
	if attached != nil && havePolicy {
		return attached.apply(policy)
	}
	return nil
}

func (s *Server) RevokeProcess(policyID, pid uint32, startTicks uint64) {
	s.updateMu.Lock()
	defer s.updateMu.Unlock()
	s.mu.Lock()
	if s.authorized[pid][policyID] == startTicks {
		delete(s.authorized[pid], policyID)
	}
	if len(s.authorized[pid]) == 0 {
		delete(s.authorized, pid)
	}
	var sessions []*session
	for c := range s.sessions {
		if c.pid == pid && c.startTicks == startTicks {
			sessions = append(sessions, c)
		}
	}
	s.mu.Unlock()
	for _, c := range sessions {
		_ = c.remove(policyID)
	}
}

// SetPolicy registers a new policy and sends it to attached JVMs. An existing
// ID must be removed first; in-place replacement would leave applied agent
// rules out of sync with this server snapshot.
func (s *Server) SetPolicy(policy Policy) error {
	s.updateMu.Lock()
	defer s.updateMu.Unlock()
	s.mu.Lock()
	if current, ok := s.policies[policy.ID]; ok {
		s.mu.Unlock()
		return fmt.Errorf("Java policy ID %d is already registered as %q; remove it before loading %q", policy.ID, current.Name, policy.Name)
	}
	for id, current := range s.policies {
		if id == policy.ID {
			continue
		}
		for _, candidate := range policy.Patches {
			for _, existing := range current.Patches {
				if candidate.Class != existing.Class {
					continue
				}
				for _, a := range candidate.Versions {
					for _, b := range existing.Versions {
						if a == b {
							s.mu.Unlock()
							return fmt.Errorf("Java patch for %s on Java %d conflicts with policy %q", candidate.Class, a, current.Name)
						}
					}
				}
			}
		}
	}
	if policy.Trust != nil {
		for c := range s.sessions {
			if s.authorized[c.pid][policy.ID] == c.startTicks {
				s.mu.Unlock()
				return errors.New("Java trust policy cannot be added to an attached JVM")
			}
		}
	}
	s.policies[policy.ID] = policy
	sessions := make([]*session, 0, len(s.sessions))
	for c := range s.sessions {
		if s.authorized[c.pid][policy.ID] == c.startTicks {
			sessions = append(sessions, c)
		}
	}
	s.mu.Unlock()
	var errs []error
	attempted := make([]uint32, 0, len(sessions))
	for _, c := range sessions {
		attempted = append(attempted, c.pid)
		if err := c.apply(policy); err != nil {
			errs = append(errs, fmt.Errorf("JVM %d: %w", c.pid, err))
		}
	}
	if len(errs) != 0 && len(policy.Patches) != 0 {
		for _, c := range sessions {
			if err := c.remove(policy.ID); err != nil {
				errs = append(errs, fmt.Errorf("JVM %d policy cleanup: %w", c.pid, err))
				// A closed control channel makes the agent discard all active
				// rules. Keep installed replacement bytes in that JVM.
				_ = c.conn.Close()
			}
		}
		s.mu.Lock()
		delete(s.policies, policy.ID)
		for pid, policies := range s.authorized {
			delete(policies, policy.ID)
			if len(policies) == 0 {
				delete(s.authorized, pid)
			}
		}
		s.mu.Unlock()
		sort.Slice(attempted, func(i, j int) bool { return attempted[i] < attempted[j] })
		return fmt.Errorf("Java patch policy %q failed across JVMs %v; agent rules were removed or their control sessions closed, but replacement bytes may already remain in those JVMs: %w",
			policy.Name, attempted, errors.Join(errs...))
	}
	return errors.Join(errs...)
}

func (s *Server) RemovePolicy(id uint32) error {
	s.updateMu.Lock()
	defer s.updateMu.Unlock()
	s.mu.Lock()
	delete(s.policies, id)
	for pid, policies := range s.authorized {
		delete(policies, id)
		if len(policies) == 0 {
			delete(s.authorized, pid)
		}
	}
	sessions := make([]*session, 0, len(s.sessions))
	for c := range s.sessions {
		sessions = append(sessions, c)
	}
	s.mu.Unlock()
	var errs []error
	for _, c := range sessions {
		if err := c.remove(id); err != nil {
			errs = append(errs, fmt.Errorf("JVM %d: %w", c.pid, err))
		}
	}
	return errors.Join(errs...)
}

func (s *Server) Listen(ctx context.Context) (err error) {
	defer func() { s.signalReady(err) }()
	if s.path == "" || !filepath.IsAbs(s.path) || strings.ContainsRune(s.path, '\x00') {
		return fmt.Errorf("invalid Java IPC socket path %q", s.path)
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0755); err != nil {
		return err
	}
	_ = os.Remove(s.path)
	addr := &net.UnixAddr{Name: s.path, Net: "unixpacket"}
	l, err := net.ListenUnix("unixpacket", addr)
	if err != nil {
		return fmt.Errorf("listen on Java IPC socket: %w", err)
	}
	s.listener = l
	if err := os.Chmod(s.path, 0666); err != nil {
		l.Close()
		return err
	}
	s.signalReady(nil)
	defer os.Remove(s.path)
	go func() { <-ctx.Done(); _ = l.Close() }()
	for {
		conn, err := l.AcceptUnix()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		go s.handle(conn)
	}
}

// ListenTarget makes a one-use control socket in a private directory in the
// target JVM's /tmp. Its process-identity name lets a replacement Agent reopen
// the same path after a restart. The directory prevents an unprivileged JVM
// from replacing the controller socket while the Agent is restarting.
func (s *Server) ListenTarget(pid int, startTicks uint64) (string, func(), error) {
	if pid <= 1 {
		return "", nil, fmt.Errorf("invalid JVM pid %d", pid)
	}
	dirName := fmt.Sprintf(".tetragon-java-%d-%x", pid, startTicks)
	hostDir := filepath.Join("/proc", strconv.Itoa(pid), "root", "tmp", dirName)
	if err := os.Mkdir(hostDir, 0711); err != nil && !errors.Is(err, os.ErrExist) {
		return "", nil, fmt.Errorf("create target Java control directory: %w", err)
	}
	info, err := os.Lstat(hostDir)
	if err != nil {
		return "", nil, err
	}
	owner, ok := info.Sys().(*syscall.Stat_t)
	if !info.IsDir() || !ok || owner.Uid != uint32(os.Geteuid()) || info.Mode().Perm()&0022 != 0 {
		return "", nil, fmt.Errorf("target Java control directory %s has unsafe ownership or permissions", hostDir)
	}
	if err := os.Chmod(hostDir, 0711); err != nil {
		return "", nil, err
	}
	hostPath := filepath.Join(hostDir, "java.sock")
	if info, err := os.Lstat(hostPath); err == nil {
		if info.Mode()&os.ModeSocket == 0 {
			return "", nil, fmt.Errorf("target Java control path %s is not a socket", hostPath)
		}
		if err := os.Remove(hostPath); err != nil {
			return "", nil, err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", nil, err
	}
	listener, err := net.ListenUnix("unixpacket", &net.UnixAddr{Name: hostPath, Net: "unixpacket"})
	if err != nil {
		return "", nil, fmt.Errorf("listen in JVM mount namespace: %w", err)
	}
	listener.SetUnlinkOnClose(false)
	if err := os.Chmod(hostPath, 0666); err != nil {
		_ = listener.Close()
		_ = os.Remove(hostPath)
		return "", nil, err
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = listener.SetDeadline(time.Now().Add(30 * time.Second))
		for {
			conn, err := listener.AcceptUnix()
			if err != nil {
				return
			}
			peer, peerErr := peerPID(conn)
			current, identityErr := processStartTicks(pid)
			if peerErr != nil || identityErr != nil || peer != pid || current != startTicks {
				_ = conn.Close()
				continue
			}
			go s.handle(conn)
			return
		}
	}()
	var once sync.Once
	cleanup := func() {
		once.Do(func() {
			_ = listener.Close()
			<-done
			_ = os.Remove(hostPath)
		})
	}
	return filepath.Join("/tmp", dirName, "java.sock"), cleanup, nil
}

func (s *Server) handle(conn *net.UnixConn) {
	defer conn.Close()
	pid, err := peerPID(conn)
	if err != nil || pid <= 1 {
		return
	}
	startTicks, err := processStartTicks(pid)
	if err != nil {
		return
	}
	buf := make([]byte, MsgMaxSize)
	_ = conn.SetReadDeadline(time.Now().Add(15 * time.Second))
	n, _, flags, _, err := conn.ReadMsgUnix(buf, nil)
	if err != nil || flags&unix.MSG_TRUNC != 0 {
		return
	}
	h, payload, err := ParseMessage(buf[:n])
	if err != nil || h.Type != MsgHello || len(payload) < 4 {
		return
	}
	version := binary.LittleEndian.Uint32(payload[:4])
	if version != ProtoVersion {
		return
	}
	versionOffset := 4
	jvmVersion, err := readString(payload, &versionOffset)
	if err != nil || versionOffset != len(payload) || len(jvmVersion) > 255 {
		return
	}
	if h.Flags & ^uint16(HelloStartup|HelloGCEvents) != 0 {
		return
	}
	startup := h.Flags&HelloStartup != 0
	key := processKey{pid: uint32(pid), startTicks: startTicks}
	if startup {
		s.mu.Lock()
		if _, exists := s.startup[key]; exists {
			s.mu.Unlock()
			return
		}
		for c := range s.sessions {
			if c.pid == key.pid && c.startTicks == key.startTicks {
				s.mu.Unlock()
				return
			}
		}
		s.startup[key] = struct{}{}
		s.mu.Unlock()
		defer func() {
			s.mu.Lock()
			delete(s.startup, key)
			s.mu.Unlock()
		}()
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		valid := false
		if startup {
			matches, known := s.matchingStartupPolicies(pid)
			if known && len(matches) == 0 {
				msg, _ := (Header{Type: MsgStartSkip}).Message(nil)
				_, _ = conn.Write(msg)
				return
			}
			if known {
				s.mu.Lock()
				valid = true
				for _, id := range matches {
					if s.authorized[key.pid][id] != startTicks {
						valid = false
						break
					}
				}
				s.mu.Unlock()
			}
		} else {
			s.mu.Lock()
			for _, start := range s.authorized[key.pid] {
				if start == startTicks {
					valid = true
					break
				}
			}
			s.mu.Unlock()
		}
		if valid {
			break
		}
		if !startup || time.Now().After(deadline) {
			return
		}
		current, err := processStartTicks(pid)
		if err != nil || current != startTicks {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	_ = conn.SetReadDeadline(time.Time{})
	ring, err := NewRing(4 << 20)
	if err != nil {
		return
	}
	c := &session{
		server:       s,
		conn:         conn,
		pid:          uint32(pid),
		startTicks:   startTicks,
		execKtime:    processExecKtime(uint32(pid)),
		jvmVersion:   jvmVersion,
		startup:      startup,
		gcEvents:     h.Flags&HelloGCEvents != 0,
		ring:         ring,
		methods:      make(map[uint64]methodDefinition),
		classes:      make(map[uint64]classDefinition),
		trustPending: make(map[uint64]time.Time),
		applied:      make(map[uint32]bool),
	}
	// Publish the session only while its command lock is held. Concurrent
	// policy changes must follow the complete initial policy snapshot, so a
	// removal cannot run before an initial commit and then be undone by it.
	c.mu.Lock()
	s.mu.Lock()
	s.sessions[c] = struct{}{}
	policies := make([]Policy, 0, len(s.policies))
	for policyID, authorizedStart := range s.authorized[uint32(pid)] {
		if authorizedStart != startTicks {
			continue
		}
		if p, ok := s.policies[policyID]; ok {
			policies = append(policies, p)
		}
	}
	if len(policies) == 0 {
		delete(s.sessions, c)
		s.mu.Unlock()
		c.mu.Unlock()
		_ = ring.Close()
		return
	}
	s.mu.Unlock()
	defer func() {
		c.demoteTrust()
		s.mu.Lock()
		delete(s.sessions, c)
		s.mu.Unlock()
		_ = ring.Close()
	}()
	initErr := func() error {
		if err := c.sendRing(); err != nil {
			return err
		}
		for _, p := range policies {
			if err := c.applyLocked(p); err != nil {
				return err
			}
		}
		for _, p := range policies {
			if err := c.prepareTrustLocked(p); err != nil {
				logger.GetLogger().Error("Java trust startup enrollment failed",
					"pid", c.pid, "policy", p.Name, "error", err)
				// An unsupported JDK must not discard other Java policies on
				// this JVM. Remove this policy before START_READY; the sensor
				// will report its missing trust coverage on the next scan.
				if removeErr := c.removeLocked(p.ID); removeErr != nil {
					return errors.Join(err, removeErr)
				}
			}
		}
		if startup && os.Getenv("TETRAGON_JAVA_PROVENANCE_DEBUG") == "1" {
			ids := make([]uint32, 0, len(c.applied))
			for id := range c.applied {
				ids = append(ids, id)
			}
			logger.GetLogger().Info("Java startup policy handoff",
				"pid", c.pid, "matchingPolicies", len(policies),
				"appliedPolicies", ids)
		}
		if startup {
			return c.commandLocked(MsgStartReady, nil)
		}
		return nil
	}()
	c.mu.Unlock()
	if initErr != nil {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := c.drain(ctx); err != nil && !errors.Is(err, context.Canceled) {
		logger.GetLogger().Error("Java agent session drain failed",
			"pid", c.pid, "error", err)
	}
}

// matchingStartupPolicies snapshots all policy selectors before Agent_OnLoad
// can continue. Every matching sensor must authorize the process, otherwise
// an inventory policy may arrive after the JVM has already loaded classes.
// Unknown /proc state cannot be treated as no matching policy.
func (s *Server) matchingStartupPolicies(pid int) ([]uint32, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	matches := make([]uint32, 0, len(s.policies))
	for id, policy := range s.policies {
		if len(policy.Executables) != 0 {
			exe, err := os.Readlink(filepath.Join("/proc", strconv.Itoa(pid), "exe"))
			if err != nil {
				return nil, false
			}
			matched := false
			for _, target := range policy.Executables {
				if exe == target {
					matched = true
					break
				}
			}
			if !matched {
				continue
			}
		}
		if len(policy.ArgsContains) != 0 {
			cmd, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "cmdline"))
			if err != nil || len(cmd) == 0 {
				return nil, false
			}
			matched := true
			for _, token := range policy.ArgsContains {
				found := false
				for _, arg := range bytes.Split(cmd, []byte{0}) {
					if bytes.Contains(arg, []byte(token)) {
						found = true
						break
					}
				}
				if !found {
					matched = false
					break
				}
			}
			if !matched {
				continue
			}
		}
		matches = append(matches, id)
	}
	return matches, true
}

func processStartTicks(pid int) (uint64, error) {
	data, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "stat"))
	if err != nil {
		return 0, err
	}
	end := strings.LastIndexByte(string(data), ')')
	if end < 0 {
		return 0, fmt.Errorf("malformed process stat")
	}
	fields := strings.Fields(string(data[end+1:]))
	if len(fields) <= 19 {
		return 0, fmt.Errorf("process stat lacks start time")
	}
	return strconv.ParseUint(fields[19], 10, 64)
}

// processExecKtime reads the kernel-owned execution generation. A PID and
// /proc start time survive exec and cannot bind class evidence to one JVM.
// Missing or mismatched map data leaves source trust unknown.
func processExecKtime(pid uint32) uint64 {
	path := filepath.Join(bpf.MapPrefixPath(), "execve_map")
	m, err := ebpf.LoadPinnedMap(path, &ebpf.LoadPinOptions{ReadOnly: true})
	if err != nil {
		return 0
	}
	defer m.Close()
	var value execvemap.ExecveValue
	if err := m.Lookup(&execvemap.ExecveKey{Pid: pid}, &value); err != nil ||
		value.Process.Pid != pid {
		return 0
	}
	return value.Process.Ktime
}

func peerPID(conn *net.UnixConn) (int, error) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return 0, err
	}
	var cred *unix.Ucred
	var inner error
	err = raw.Control(func(fd uintptr) {
		cred, inner = unix.GetsockoptUcred(
			int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED,
		)
	})
	if err != nil {
		return 0, err
	}
	if inner != nil {
		return 0, inner
	}
	return int(cred.Pid), nil
}

func (c *session) sendRing() error {
	p := make([]byte, 8)
	binary.LittleEndian.PutUint64(p, uint64(len(c.ring.data)))
	msg, err := (Header{Type: MsgRing}).Message(p)
	if err != nil {
		return err
	}
	raw, err := c.conn.SyscallConn()
	if err != nil {
		return err
	}
	var sendErr error
	err = raw.Write(func(fd uintptr) bool {
		rights := unix.UnixRights(c.ring.FD())
		n, e := unix.SendmsgN(int(fd), msg, rights, nil, unix.MSG_NOSIGNAL)
		if e == unix.EAGAIN {
			return false
		}
		if e != nil {
			sendErr = e
		} else if n != len(msg) {
			sendErr = fmt.Errorf("short Java ring handoff: %d/%d", n, len(msg))
		}
		return true
	})
	if err != nil {
		return err
	}
	return sendErr
}

func (c *session) commandLocked(typ uint16, payload []byte) error {
	c.seq++
	seq := c.seq
	msg, err := (Header{Type: typ, Seq: seq}).Message(payload)
	if err != nil {
		return err
	}
	if _, err = c.conn.Write(msg); err != nil {
		return err
	}
	buf := make([]byte, MsgMaxSize)
	deadline := 10 * time.Second
	if typ == MsgPolicyCommit {
		deadline = 60 * time.Second // loaded class retransformation can be slow
	}
	_ = c.conn.SetReadDeadline(time.Now().Add(deadline))
	defer c.conn.SetReadDeadline(time.Time{})
	n, err := c.conn.Read(buf)
	if err != nil {
		return err
	}
	h, data, err := ParseMessage(buf[:n])
	if err != nil {
		return err
	}
	if h.Type != MsgAck || h.Seq != seq {
		return fmt.Errorf("unexpected JVMTI acknowledgement type=%d seq=%d", h.Type, h.Seq)
	}
	if len(data) < 12 {
		return fmt.Errorf("truncated JVMTI acknowledgement")
	}
	status := int32(binary.LittleEndian.Uint32(data[4:8]))
	if status != 0 {
		message := ""
		if len(data) >= 14 {
			n := int(binary.LittleEndian.Uint16(data[12:14]))
			if n <= len(data)-14 {
				message = string(data[14 : 14+n])
			}
		}
		return fmt.Errorf("JVMTI agent rejected command: %d: %s", status, message)
	}
	return nil
}

func (c *session) apply(p Policy) (err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.applyLocked(p)
}

// applyLocked runs as part of the initial session handoff or a later policy
// update. The caller serializes it with every other command on this session.
func (c *session) applyLocked(p Policy) (err error) {
	if c.applied[p.ID] {
		return nil
	}
	defer func() {
		if err != nil {
			var id [4]byte
			binary.LittleEndian.PutUint32(id[:], p.ID)
			_ = c.commandLocked(MsgPolicyRemove, id[:])
			delete(c.applied, p.ID)
		}
	}()
	for _, hook := range p.Hooks {
		data, err := EncodeHook(hook)
		if err != nil {
			return err
		}
		if err := c.commandLocked(MsgHookAdd, data); err != nil {
			return err
		}
	}
	for _, patch := range p.Patches {
		data, err := EncodePatch(patch)
		if err != nil {
			return err
		}
		if err := c.commandLocked(MsgPatchAdd, data); err != nil {
			return err
		}
	}
	var data [4]byte
	binary.LittleEndian.PutUint32(data[:], p.ID)
	if err := c.commandLocked(MsgPolicyCommit, data[:]); err != nil {
		return err
	}
	c.applied[p.ID] = true
	return nil
}

func (c *session) remove(id uint32) error {
	c.mu.Lock()
	if err := c.removeLocked(id); err != nil {
		c.mu.Unlock()
		return err
	}
	c.mu.Unlock()
	c.removeTrust(id)
	return nil
}

func (c *session) removeLocked(id uint32) error {
	var p [4]byte
	binary.LittleEndian.PutUint32(p[:], id)
	if err := c.commandLocked(MsgPolicyRemove, p[:]); err != nil {
		return err
	}
	delete(c.applied, id)
	return nil
}

func (c *session) drain(ctx context.Context) error {
	for {
		if c.peerClosed() {
			if os.Getenv("TETRAGON_JAVA_PROVENANCE_DEBUG") == "1" {
				logger.GetLogger().Info("Java provenance control peer closed",
					"pid", c.pid, "execKtime", c.execKtime)
			}
			return nil
		}
		_, droppedDefinitions := c.ring.Dropped()
		if droppedDefinitions != 0 {
			c.poisonTrust()
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
		err := c.ring.Drain(func(rec Record) error {
			switch rec.Type {
			case RecClassDef:
				return c.classDef(rec.Data)
			case RecClassPublished:
				return c.classPublished(rec.Data)
			case RecClassSource:
				return c.classSource(rec.Data)
			case RecMethodDef:
				return c.methodDef(rec.Data)
			case RecMethodEntry:
				return c.methodEntry(rec.Data)
			case RecInputDecision:
				return c.methodInput(rec.Data)
			default:
				return fmt.Errorf("unknown Java ring record type %d", rec.Type)
			}
		})
		if err != nil {
			return err
		}
		if err := c.retryPendingTrust(); err != nil {
			return err
		}
		// The native producer wakes this word when the consumer is waiting. A
		// bounded futex wait also notices JVM termination without a wakeup.
		notify := (*uint32)(unsafe.Pointer(&c.ring.data[ringOffNotify]))
		waiting := (*uint32)(unsafe.Pointer(&c.ring.data[ringOffConsumerWaiting]))
		atomic.StoreUint32(waiting, 1)
		producerPos := (*uint64)(unsafe.Pointer(&c.ring.data[ringOffProducerPos]))
		consumerPos := (*uint64)(unsafe.Pointer(&c.ring.data[ringOffConsumerPos]))
		if atomic.LoadUint64(producerPos) == atomic.LoadUint64(consumerPos) {
			ts := unix.NsecToTimespec(int64(100 * time.Millisecond))
			_, _, errno := unix.Syscall6(
				unix.SYS_FUTEX,
				uintptr(unsafe.Pointer(notify)),
				0,
				uintptr(atomic.LoadUint32(notify)),
				uintptr(unsafe.Pointer(&ts)),
				0,
				0,
			)
			if errno != 0 && errno != unix.EAGAIN && errno != unix.EINTR && errno != unix.ETIMEDOUT {
				return errno
			}
		}
		atomic.StoreUint32(waiting, 0)
	}
}

// classDef records the agent's definition identity without promoting its
// source. A kernel source join and JVM publication witness are still required
// before ClassifyClass can return higher trust.
func (c *session) classDef(data []byte) error {
	if len(data) < 60 {
		return fmt.Errorf("truncated Java class definition")
	}
	loaderID := binary.LittleEndian.Uint64(data[:8])
	generation := binary.LittleEndian.Uint64(data[8:16])
	byteLen := binary.LittleEndian.Uint32(data[16:20])
	classLen := int(binary.LittleEndian.Uint16(data[20:22]))
	loadKind := binary.LittleEndian.Uint16(data[22:24])
	used := 60 + classLen
	padding := (RecAlign - used%RecAlign) % RecAlign
	if generation == 0 || byteLen == 0 || classLen > 4096 ||
		(loadKind != ClassLoadInitial && loadKind != ClassLoadExisting) ||
		used > len(data) || len(data)-used != padding {
		return fmt.Errorf("invalid Java class definition identity or length")
	}
	for _, b := range data[used:] {
		if b != 0 {
			return fmt.Errorf("nonzero Java class definition padding")
		}
	}
	c.classMu.Lock()
	if _, exists := c.classes[generation]; exists {
		c.classMu.Unlock()
		return fmt.Errorf("reused Java class definition generation %d", generation)
	}
	if len(c.classes) >= maxClassDefinitions {
		c.classMu.Unlock()
		return fmt.Errorf("Java class definition capacity exceeded")
	}
	if loadKind == ClassLoadExisting {
		// Redefinition may replace code while an older generation is active.
		// Retire every positive decision for this JVM for the rest of this
		// session; the operation gate remains armed and treats it as lower.
		c.poisonTrust()
	}
	c.classes[generation] = classDefinition{
		name:           string(data[60:used]),
		callbackLen:    byteLen,
		classFileMinor: binary.LittleEndian.Uint16(data[56:58]),
		classFileMajor: binary.LittleEndian.Uint16(data[58:60]),
		evidence: ClassEvidence{
			Identity: DefinitionIdentity{
				PID: c.pid, StartTicks: c.startTicks, ExecKtime: c.execKtime,
				LoaderID: loaderID, Generation: generation,
			},
			LoadKind: loadKind,
			Origin:   OriginUnresolved,
		},
	}
	definition := c.classes[generation]
	copy(definition.evidence.CallbackDigest[:], data[24:56])
	c.classes[generation] = definition
	c.classMu.Unlock()
	c.emitClassUpdate(ClassUpdateDefinition, definition)
	return nil
}

// classPublished accepts only a ClassPrepare witness for the exact initial
// definition identity already received from this JVM. It does not promote
// source trust: backing and final-byte proofs remain independent requirements.
func (c *session) classPublished(data []byte) error {
	if len(data) != 24 {
		return fmt.Errorf("invalid Java class publication size %d", len(data))
	}
	loaderID := binary.LittleEndian.Uint64(data[:8])
	generation := binary.LittleEndian.Uint64(data[8:16])
	definingTID := binary.LittleEndian.Uint32(data[16:20])
	if definingTID == 0 || binary.LittleEndian.Uint32(data[20:24]) != 0 {
		return errors.New("invalid Java class publication thread or padding")
	}
	c.classMu.Lock()
	definition, ok := c.classes[generation]
	if !ok || definition.evidence.Identity.LoaderID != loaderID ||
		definition.evidence.LoadKind != ClassLoadInitial ||
		definition.evidence.DefinitionPublished {
		c.classMu.Unlock()
		return fmt.Errorf("unmatched or duplicate Java class publication %d", generation)
	}
	definition.evidence.DefinitionPublished = true
	definition.evidence.Identity.DefiningTID = definingTID
	c.classes[generation] = definition
	c.classMu.Unlock()
	c.emitClassUpdate(ClassUpdatePublication, definition)
	if err := c.publishTrust(definition); err != nil {
		return err
	}
	if c.hasTrustPolicies() && !c.hasPublishedTrust(definition) {
		if len(c.trustPending) >= 4096 {
			return errors.New("Java pending trust publication capacity exceeded")
		}
		c.trustPending[generation] = time.Now().Add(5 * time.Second)
	}
	return nil
}

// classSource records a JVM-reported source claim for the exact definition.
// It never changes the class's trust classification on its own.
func (c *session) classSource(data []byte) error {
	if len(data) < 24 {
		return errors.New("truncated Java class source")
	}
	loaderID := binary.LittleEndian.Uint64(data[:8])
	generation := binary.LittleEndian.Uint64(data[8:16])
	kind := binary.LittleEndian.Uint16(data[16:18])
	urlLen := int(binary.LittleEndian.Uint16(data[18:20]))
	loaderKind := data[20]
	used := 24 + urlLen
	padding := (RecAlign - used%RecAlign) % RecAlign
	if generation == 0 || urlLen > 4096 || used > len(data) ||
		len(data)-used != padding || loaderKind > ClassLoaderOther ||
		data[21] != 0 || data[22] != 0 || data[23] != 0 ||
		(kind == ClassSourceURL && urlLen == 0) ||
		(kind != ClassSourceURL && urlLen != 0) ||
		kind < ClassSourceURL || kind > ClassSourceUnavailable {
		return errors.New("invalid Java class source record")
	}
	for _, b := range data[used:] {
		if b != 0 {
			return errors.New("nonzero Java class source padding")
		}
	}
	c.classMu.Lock()
	definition, ok := c.classes[generation]
	if !ok || definition.evidence.Identity.LoaderID != loaderID ||
		definition.evidence.SourceKind != 0 {
		c.classMu.Unlock()
		return fmt.Errorf("unmatched or duplicate Java class source %d", generation)
	}
	definition.evidence.SourceKind = kind
	definition.evidence.SourceLoaderKind = loaderKind
	definition.evidence.SourceURL = string(data[24:used])
	c.classes[generation] = definition
	c.classMu.Unlock()
	c.emitClassUpdate(ClassUpdateSourceClaim, definition)
	return c.publishTrust(definition)
}

func (c *session) peerClosed() bool {
	raw, err := c.conn.SyscallConn()
	if err != nil {
		if os.Getenv("TETRAGON_JAVA_PROVENANCE_DEBUG") == "1" {
			logger.GetLogger().Info("Java provenance control liveness failed",
				"pid", c.pid, "error", err)
		}
		return true
	}
	closed := false
	var pollErr error
	var revents int16
	err = raw.Control(func(fd uintptr) {
		poll := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLHUP | unix.POLLERR | unix.POLLRDHUP}}
		for attempts := 0; attempts < 8; attempts++ {
			n, e := unix.Poll(poll, 0)
			if errors.Is(e, unix.EINTR) {
				if attempts == 7 {
					pollErr = e
					closed = true
				}
				continue
			}
			if e != nil {
				pollErr = e
				closed = true
			} else if n > 0 {
				revents = poll[0].Revents
				closed = revents&(unix.POLLHUP|unix.POLLERR|unix.POLLRDHUP) != 0
			}
			break
		}
	})
	if (err != nil || closed) && os.Getenv("TETRAGON_JAVA_PROVENANCE_DEBUG") == "1" {
		logger.GetLogger().Info("Java provenance control liveness ended",
			"pid", c.pid, "controlError", err,
			"pollError", pollErr, "revents", revents)
	}
	return err != nil || closed
}

func (c *session) methodDef(data []byte) error {
	if len(data) < 40 {
		return fmt.Errorf("truncated Java method definition")
	}
	key := binary.LittleEndian.Uint64(data[:8])
	loaderID := binary.LittleEndian.Uint64(data[8:16])
	generation := binary.LittleEndian.Uint64(data[16:24])
	loadKind := binary.LittleEndian.Uint16(data[38:40])
	if key == 0 || generation == 0 ||
		(loadKind != ClassLoadInitial && loadKind != ClassLoadExisting) {
		return fmt.Errorf("invalid Java method definition identity")
	}
	pol := binary.LittleEndian.Uint32(data[24:28])
	hook := binary.LittleEndian.Uint32(data[28:32])
	cl := int(binary.LittleEndian.Uint16(data[32:34]))
	nl := int(binary.LittleEndian.Uint16(data[34:36]))
	dl := int(binary.LittleEndian.Uint16(data[36:38]))
	used := 40 + cl + nl + dl
	padding := (RecAlign - used%RecAlign) % RecAlign
	if used > len(data) || len(data)-used != padding {
		return fmt.Errorf("invalid Java method definition lengths")
	}
	for _, b := range data[used:] {
		if b != 0 {
			return fmt.Errorf("nonzero Java method definition padding")
		}
	}
	definition := methodDefinition{
		key:        key,
		loaderID:   loaderID,
		generation: generation,
		policyID:   pol,
		hookID:     hook,
		loadKind:   loadKind,
		className:  string(data[40 : 40+cl]),
		methodName: string(data[40+cl : 40+cl+nl]),
		descriptor: string(data[40+cl+nl : used]),
	}
	if prior, ok := c.methods[key]; ok && prior != definition {
		return fmt.Errorf("Java method key %d changed identity", key)
	}
	c.classMu.RLock()
	class, ok := c.classes[generation]
	c.classMu.RUnlock()
	if !ok || class.evidence.Identity.LoaderID != loaderID ||
		class.evidence.LoadKind != loadKind || class.name != definition.className {
		return fmt.Errorf("Java method definition has no matching class callback")
	}
	c.methods[key] = definition
	return nil
}

func (c *session) methodEntry(data []byte) error {
	if len(data) < 24 {
		return fmt.Errorf("truncated Java method entry")
	}
	key := binary.LittleEndian.Uint64(data[:8])
	ktime := binary.LittleEndian.Uint64(data[8:16])
	tid := binary.LittleEndian.Uint32(data[16:20])
	def, ok := c.methods[key]
	if !ok {
		return nil
	}
	c.server.mu.Lock()
	p, ok := c.server.policies[def.policyID]
	c.server.mu.Unlock()
	if !ok || c.server.sink == nil {
		return nil
	}
	meta := p.Meta[def.hookID]
	c.server.sink(
		c.pid,
		tid,
		ktime,
		stableMethodID(def.className, def.methodName, def.descriptor),
		def.className,
		def.methodName,
		def.descriptor,
		p.Name,
		meta.Message,
		meta.Tags,
	)
	return nil
}

// methodInput sends the normal Java event without copying the argument or
// matched pattern into telemetry. A matched rule and unavailable evidence
// remain distinguishable to the policy operator.
func (c *session) methodInput(data []byte) error {
	if len(data) != 24 || data[22] != 0 || data[23] != 0 ||
		data[20] > InputTerminateJVM ||
		(data[21] != 1 && data[21] != 2) ||
		(data[20] == 0 && data[21] != 2) {
		return fmt.Errorf("invalid Java input decision record")
	}
	key := binary.LittleEndian.Uint64(data[:8])
	ktime := binary.LittleEndian.Uint64(data[8:16])
	tid := binary.LittleEndian.Uint32(data[16:20])
	def, ok := c.methods[key]
	if !ok {
		return nil
	}
	c.server.mu.Lock()
	p, ok := c.server.policies[def.policyID]
	c.server.mu.Unlock()
	if !ok || c.server.sink == nil {
		return nil
	}
	meta := p.Meta[def.hookID]
	tags := append([]string(nil), meta.Tags...)
	tags = append(tags, "java-input-rule")
	message := meta.Message
	if data[21] == 2 {
		tags = append(tags, "input-unavailable")
		message += " Java input unavailable"
	} else {
		tags = append(tags, "input-match")
		message += " Java input rule matched"
	}
	switch data[20] {
	case InputLogOnly:
		tags = append(tags, "log-only")
	case InputDeny:
		tags = append(tags, "deny-call")
	case InputTerminateJVM:
		tags = append(tags, "terminate-jvm")
	default:
		tags = append(tags, "ignore")
	}
	c.server.sink(c.pid, tid, ktime,
		stableMethodID(def.className, def.methodName, def.descriptor),
		def.className, def.methodName, def.descriptor, p.Name,
		message, tags)
	return nil
}

func stableMethodID(className, methodName, descriptor string) uint64 {
	h := fnv.New64a()
	for _, value := range []string{className, methodName, descriptor} {
		_, _ = h.Write([]byte(value))
		_, _ = h.Write([]byte{0})
	}
	return h.Sum64()
}
