// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

//go:build linux

package tracing

import (
	"google.golang.org/protobuf/types/known/wrapperspb"

	"github.com/cilium/tetragon/api/v1/tetragon"
	"github.com/cilium/tetragon/pkg/javaagent"
	"github.com/cilium/tetragon/pkg/ktime"
	"github.com/cilium/tetragon/pkg/process"
	"github.com/cilium/tetragon/pkg/reader/notify"
	"github.com/cilium/tetragon/pkg/tracingpolicy"
)

// MsgJavaClassEvent transports an unverified class observation separately
// from Java method-entry events. ObservedKtime is when Tetragon drained the
// agent record, not a JVM callback timestamp.
type MsgJavaClassEvent struct {
	javaagent.ClassEvent
	ObservedKtime uint64
}

func (msg *MsgJavaClassEvent) Notify() bool { return true }

func (msg *MsgJavaClassEvent) Cast(o any) notify.Message {
	return new(o.(MsgJavaClassEvent))
}

func (msg *MsgJavaClassEvent) PolicyInfo() tracingpolicy.PolicyInfo {
	return tracingpolicy.PolicyInfo{Name: msg.PolicyName, Hook: "java:class"}
}

// Class events carry their own durable JVM identity and do not wait for
// process-cache enrichment, which could otherwise discard early definitions.
func (msg *MsgJavaClassEvent) RetryInternal(_ notify.Event, _ uint64) (*process.ProcessInternal, error) {
	return nil, nil
}

func (msg *MsgJavaClassEvent) Retry(_ *process.ProcessInternal, _ notify.Event) error {
	return nil
}

func (msg *MsgJavaClassEvent) HandleMessage() *tetragon.GetEventsResponse {
	class := msg.Class
	var digest []byte
	if class.DigestAvailable {
		digest = append(digest, class.CallbackSHA256[:]...)
	}
	event := &tetragon.ProcessJavaClass{
		Pid: msg.PID, StartTicks: msg.StartTicks, ExecKtime: msg.ExecKtime,
		LoaderId: class.LoaderID, Generation: class.Generation,
		ClassName: class.Name, ClassFileMajor: uint32(class.ClassFileMajor),
		ClassFileMinor:     uint32(class.ClassFileMinor),
		CallbackByteLength: class.ByteLength, CallbackSha256: digest,
		CallbackDigestAvailable: class.DigestAvailable,
		LoadKind:                uint32(class.LoadKind),
		UpdateKind:              tetragon.JavaClassUpdateKind(msg.Update),
		DefinitionPublished:     class.Published, DefiningTid: class.DefiningTID,
		SourceKind:       uint32(class.SourceKind),
		SourceLoaderKind: uint32(class.SourceLoaderKind), SourceUrl: class.SourceURL,
		StartupCapture:      msg.StartupCapture,
		DroppedDefinitions:  msg.DroppedDefinitions,
		DroppedSourceClaims: msg.DroppedSourceClaims,
		DroppedExportEvents: msg.DroppedExportEvents,
		PolicyName:          msg.PolicyName,
		JvmVersion:          msg.JVMVersion,
	}
	// Enrich only when the cached exec exactly matches the kernel-owned
	// generation recorded at JVM attachment. A reused PID or later exec must
	// never replace the explicit class identity.
	if msg.ExecKtime != 0 {
		if proc, _ := process.GetParentProcessInternalByPID(msg.PID, msg.ExecKtime); proc != nil {
			candidate := proc.GetProcessCopy()
			if candidate != nil && candidate.ExecId == process.GetProcessID(msg.PID, msg.ExecKtime) {
				event.Process = candidate
			}
		}
	}
	if event.Process == nil {
		event.Process = &tetragon.Process{
			Pid:   &wrapperspb.UInt32Value{Value: msg.PID},
			Flags: "unknown",
		}
		if msg.ExecKtime != 0 {
			event.Process.StartTime = ktime.ToProto(msg.ExecKtime)
		}
	}
	response := &tetragon.GetEventsResponse{
		Event: &tetragon.GetEventsResponse_ProcessJavaClass{ProcessJavaClass: event},
	}
	if msg.ObservedKtime != 0 {
		response.Time = ktime.ToProto(msg.ObservedKtime)
	}
	return response
}
