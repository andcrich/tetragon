<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- Copyright Authors of Tetragon -->

# Java agent attachment status

This document describes the Java attachment code on the development branch.
It is a review aid, not a claim that every JVM or container image is covered.

## Startup attachment

The Helm `rthooks.javaAgent.namespaces` setting opts selected namespaces into
NRI startup injection. The runtime hook mounts the Agent-published native
library and control socket at `/run/tetragon-java` and appends `-agentpath`
to `JAVA_TOOL_OPTIONS`. A shell wrapper that inherits the environment passes
the option to Java without needing its executable to be visible to NRI.

`Agent_OnLoad` connects to the Agent before application classes run. The
Agent checks the peer PID and process start time, chooses authorized policies,
sends a shared ring descriptor, installs hooks and patches, and then sends
`START_READY`. An unmatched JVM receives `START_SKIP`. If the native agent
can load but its controller is absent or the handshake fails or times out,
it disables its callbacks and returns control so the JVM can start. The
controller must still report the resulting loss of coverage; a running JVM
is not evidence that the agent attached successfully.

NRI skips injection when the source library or socket is missing or the
source directory is mounted `noexec`. It logs this failure and does not block
container creation. The Agent's Helm DaemonSet and NRI hook mount the same
host directory, including when `hostDir` is customized.

## Native libc compatibility

See [native agent libc compatibility](java-agent-libc-design.md) for the
automatic selection design, JVM vendor baselines, and musl lab findings.

The previous Ubuntu 24.04-built library required symbols through
`GLIBC_2.34`. In a disposable Ubuntu 20.04 container (glibc 2.31), a real
JDK 17 rejected it with `GLIBC_2.33 not found` before `Agent_OnLoad`; the JVM
did not start. Code inside the native agent cannot fail open at that point.

The Dockerfile now builds the amd64 library against the pinned glibc 2.12
manylinux2010 build image and links `librt` for `clock_gettime`. Its JDK 17
headers come from a separate Ubuntu 20.04 stage. BuildKit produced an amd64
artifact with no glibc symbol newer than `GLIBC_2.3.2`. The same source built
in that build image passed the real JVM patch and reconnect tests in a glibc
2.12 container with official OpenJDK 17 through 27. The exact Dockerfile
artifact passed those tests with OpenJDK 17 and 27. These tests ran on a
modern lab kernel; they do not establish support for old kernels.

The arm64 Dockerfile stage still cross-compiles on Ubuntu 20.04. BuildKit
produced an arm64 artifact with no glibc symbol newer than `GLIBC_2.17`.
An arm64 JVM runtime test remains outstanding.

Building against an older glibc can set a lower glibc support floor, subject
to a symbol check and real JVM tests. It does not make the library compatible
with a musl-based JVM. That needs a separate native build and a way to select
the matching library before adding `-agentpath`. The NRI adjustment does not
expose the container root filesystem, so image names or host libc cannot
reliably choose the guest ABI.

## Live Attach and reconnect

The Java sensor scans processes matching a policy. A JVM that missed startup
injection can receive the native library through HotSpot Attach. The Agent
stages a separate executable file in the target's `/tmp`, opens a one-use
Unix socket there, and authenticates the connecting JVM by PID and process
start time. Attach can fail when disabled by JVM settings or when staging or
execution in the target mount namespace is unavailable. The JVM continues
running, but startup class observations cannot be recovered by live Attach.

The native agent remains mapped after an Agent restart. Its control thread
retries the stable socket path. A replacement Agent sends a new ring and
policy snapshot. Method hooks are removed on disconnect and can be installed
again after reconnect. A replacement patch can match a previously patched
class against the stored original bytes. Connection attempts use nonblocking
Unix sockets so a full accept queue cannot pin the reconnect thread in
`connect()`.

The trust backend enrolls only during startup. Source evidence for classes
loaded before a controller restart cannot be reconstructed from a new ring.
The Agent rejects late trust authorization, including after a reconnect, and
logs a coverage-loss warning for a matching JVM that has no startup session.
It allows a short grace period for a newly starting JVM to send its startup
handshake. Restoring class-origin trust requires restarting that JVM with
startup injection. The warning is an Agent log; there is no structured
coverage-loss event or Kubernetes status condition yet.

## Java class patches

Policies carry class bytes and SHA-256 selectors. The Agent validates the
internal class name, class-file identity, Java feature version, and declared
replacement digest. The native agent applies a selected replacement in
`ClassFileLoadHook`; for an already loaded class it calls JVMTI
`RetransformClasses`. Retransformation can reject an unmodifiable class or a
replacement that changes its schema. No object serialization or new
classloader is involved; existing objects remain in that JVM.

Removing a patch policy removes its rules for future transformations, but
does not currently reverse bytes already installed in a loaded class. A
controller restart also does not imply rollback. The same class remains
patched, while a later definition under another classloader may load without
the patch. The native agent retains replacement bytes by loaded class
identity so later retransformation of that class can keep the patch.

The [JVMTI retransformation contract](https://docs.oracle.com/en/java/javase/24/docs/specs/jvmti.html#retransform-classes)
can retransform a loaded class from the JVM's baseline bytes, so an
explicit rollback is possible in principle. This implementation does not
currently request that reverse retransformation or report its per-class
failures. Even a successful rollback would affect new method invocations;
active frames can keep running the former method body, and field values and
prior side effects remain. Patch lifetime and rollback failure reporting
need an explicit release contract.

## Coverage limits to settle before release

- The amd64 library passed real JVM patch and reconnect tests on glibc 2.12.
  The arm64 library has a symbol check but no arm64 runtime test. A musl-based
  JVM needs a separately built and selected native library; an older glibc
  build alone does not solve that ABI difference.
- The NRI adjustment does not expose the container root filesystem for a
  reliable libc preflight. Mount policy can also make the target bind mount
  `noexec` even when the host source passes its check.
- Startup and live Attach are distinct coverage states. A live-attached JVM
  has already loaded classes before observation began.
- The current lab matrix covers Temurin JDK 17 through 27 on one Linux worker,
  plus selected Kubernetes cases. A disposable two-Pod test confirmed that
  a custom host directory is writable from an Agent-style Pod and visible
  read-only from an NRI-style Pod on the same node. The matrix does not cover
  every vendor, libc, architecture, JVM option, or mount layout.

## Code and test entry points

- NRI adjustment: `contrib/tetragon-rthooks/cmd/setup/nri.go`
- Java sensor and live Attach: `pkg/sensors/java/java_linux.go`
- Agent control protocol: `pkg/javaagent/server_linux.go`
- Native JVMTI lifecycle: `pkg/javaattach/agent/jvmti_agent.c`
- Real JVM patch and reconnect tests: `pkg/javaagent/patch_integration_linux_test.go`
- Real live Attach test: `pkg/sensors/java/live_attach_lab_linux_test.go`
