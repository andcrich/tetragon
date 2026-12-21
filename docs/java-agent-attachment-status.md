<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- Copyright Authors of Tetragon -->

# Java agent attachment status

This document describes the Java attachment code on the development branch.
It is a review aid, not a claim that every JVM or container image is covered.

Class-origin trust is experimental and disabled by default. A Java policy
containing `trust` is rejected unless the Agent starts with
`--java-class-trust-experimental=true`. The Helm equivalent is
`tetragon.javaClassTrustExperimental: true`. This gate does not affect Java
startup injection, live Attach, class inventory, method events, or class
patches. Exact JDK binary profiles and lower-trust enforcement still need a
release acceptance matrix before class-origin trust can become supported.

## Startup attachment

The Helm `rthooks.javaAgent.namespaces` setting opts selected namespaces into
NRI startup injection. The runtime hook mounts the Agent-published native
bundle and control socket at `/run/tetragon-java` and appends `-agentpath`
to `JAVA_TOOL_OPTIONS`. A shell wrapper that inherits the environment passes
the option to Java without needing its executable to be visible to NRI.

`Agent_OnLoad` connects to the Agent before application classes run. The
Agent checks the peer PID and process start time and waits for every currently
matching Java policy to authorize that JVM. It sends a shared ring descriptor,
installs hooks and patches, and then sends `START_READY`. This avoids starting
class inventory after the first class loads when several policies match. An
unmatched JVM receives `START_SKIP`. If the native agent
can load but its controller is absent or the handshake fails or times out,
it disables its callbacks and returns control so the JVM can start. The
controller must still report the resulting loss of coverage; a running JVM
is not evidence that the agent attached successfully.

If exact native source collection fails for a trust policy, the Agent removes
that policy from the startup handoff and still sends `START_READY` for other
Java policies. Class inventory and method hooks can continue while class-origin
trust remains unavailable. The Agent reports the missing trust coverage.

NRI skips injection when the source library, a bundle implementation, or
socket is missing or the source directory is mounted `noexec`. It logs this
failure and does not block
container creation. The Agent's Helm DaemonSet and NRI hook mount the same
host directory, including when `hostDir` is customized.

## Native libc compatibility

See [native agent libc compatibility](java-agent-libc-design.md) for the
automatic selection design, JVM vendor baselines, and musl lab findings.

The previous Ubuntu 24.04-built library required symbols through
`GLIBC_2.34`. In a disposable Ubuntu 20.04 container (glibc 2.31), a real
JDK 17 rejected it with `GLIBC_2.33 not found` before `Agent_OnLoad`; the JVM
did not start. Code inside the native agent cannot fail open at that point.

The Dockerfile builds the amd64 implementation against the pinned glibc 2.12
manylinux2010 build image and links `librt` for `clock_gettime`. Its JDK 17
headers come from a separate Ubuntu 20.04 stage. BuildKit produced an amd64
artifact with no glibc symbol newer than `GLIBC_2.3.2`. The same source built
in that build image passed the real JVM patch and reconnect tests in a glibc
2.12 container with official OpenJDK 17 through 27. The exact Dockerfile
artifact and the final three-file bundle passed with OpenJDK 17 through 27.
These tests ran on a modern lab kernel; they do not establish support for old
kernels.

The arm64 Dockerfile stage cross-compiles the glibc implementation on Ubuntu
20.04. BuildKit produced an arm64 artifact with no glibc symbol newer than
`GLIBC_2.17`. Alpine builds a separate musl implementation for each CPU
architecture. A libc-neutral bootstrap at the stable `tetragon-jvmti.so` path
loads the matching implementation from the same directory. The exact
Dockerfile bundles passed real patch and reconnect tests on amd64 glibc 2.12
and musl, and under arm64 emulation on Temurin 17 glibc and Alpine OpenJDK 17
musl. A missing implementation logged an error and let both amd64 JVMs start.

On 2026-12-21, a native GCP `t2a-standard-4` arm64 VM (Ubuntu 24.04,
glibc 2.39, kernel `7.0.0-1021-gcp`) built the three-file bundle from the
Dockerfile's arm64 stages. The bootstrap had no `DT_NEEDED` entry, the glibc
implementation required at most `GLIBC_2.17`, and the musl implementation
required `libc.musl-aarch64.so.1`. SHA-256-verified official OpenJDK aarch64
releases 17 through 27 all passed the real new-class patch, loaded-class
retransformation, feature mismatch, and reconnect tests on the VM and inside
an arm64 glibc 2.17 manylinux2014 container. Alpine 3.24 arm64 OpenJDK 17,
21, and 25 passed the same tests with musl; OpenJDK 17 also passed with
`gcompat` installed. Startup authorization, unmatched-policy skip, and
missing-controller fail-open tests passed on native OpenJDK 17, 21, and 27.
The JDK 21 class inventory test passed through the native producer, shared
ring, and Go consumer. The full `pkg/javaagent` and `pkg/sensors/java` test
binaries passed on arm64, with opt-in integration tests run separately.

A native arm64 K3s deployment on the same VM exercised containerd NRI with
two Pods: Temurin 17 on glibc and Alpine OpenJDK 17 on musl. The NRI hook
injected `JAVA_TOOL_OPTIONS` and the read-only agent bundle before each JVM
started. Both JVMs loaded the matching implementation, sent startup class
inventory, and produced BPF-backed `ProcessJava` method events. The test
observed 1,440 class events and 12 method events across the two JVMs. The
method policy matched both libc implementations. The full agent Docker build
needed `jvmti/` included in `.dockerignore`, and Helm needed the Java-aware
TracingPolicy CRDs synced from the generated API definitions.

Class-origin trust has one additional exact native profile: Ubuntu OpenJDK
21.0.13.1+2-1~24.04.1 arm64. Its four library BuildIDs and native layout
offsets were checked against the matching `openjdk-21-dbg` package. In native
arm64 K3s, the profile armed during NRI startup injection and classified an
application class loaded from a read-only image JAR as higher trust. The
class had a witnessed submission, source claim, and publication. The official
OpenJDK 21.0.2 aarch64 archive from `jdk.java.net` lacks a `libjvm.so`
BuildID, so this exact-profile collector rejected it before arming trust.
That JVM remained alive and retained method and inventory coverage. This is
not general arm64 or general OpenJDK class-origin support. No lower-trust
enforcement outcome was demonstrated in this arm64 test.

The Helm chart now includes `PROCESS_JAVA` and `PROCESS_JAVA_CLASS` in its
default JSON export allowlist. Its default empty-namespace deny rule applies
to non-Java events. Early Java class updates can precede process-cache Pod
metadata; denying every empty namespace previously discarded most of those
updates from the JSON file even though the Agent received them. In the K3s
test, the corrected rule exported 1,342 class updates for the profiled JDK
and 1,345 for the unsupported JDK, including each application's definition,
publication, and source claim.

The bootstrap selects the C library in the running JVM process, so NRI does
not need to infer it from the image name or entrypoint. The Agent publishes
both implementations with stable inodes for BPF marker probes. Live Attach
stages all three files in an executable target `/tmp` directory. Real live
Attach passed on amd64 musl and glibc 2.12 JVMs, including an Alpine JVM in
a short-lived Kubernetes Pod. The native trust collector verifies the inode
of the implementation actually mapped by the JVM. Its BPF provenance path
was exercised with the exact Ubuntu OpenJDK 21 arm64 profile described above;
other arm64 JDK binaries remain unsupported for class-origin trust.

On native arm64, live Attach passed into running glibc 2.17 and Alpine musl
containers, both as root and as UID 1000. A new controller reconnected to
both root JVMs; `/proc/<pid>/maps` showed the appropriate glibc or musl
implementation. All targets remained alive. With
`-XX:+DisableAttachMechanism`, Attach failed after the 10-second socket wait;
with a `noexec` target `/tmp`, HotSpot rejected the staged bootstrap. The
test confirmed that neither failure killed the running JVM. The
built-bootstrap check rejected a bundle with missing libc implementations.

## Live Attach and reconnect

The Java sensor scans processes matching a policy. A JVM that missed startup
injection can receive the native library through HotSpot Attach. The Agent
stages an executable bundle in the target's `/tmp`, opens a one-use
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
handshake. Restoring class-origin trust requires a supported exact JDK profile
and restarting that JVM with startup injection. The warning is an Agent log;
there is no structured coverage-loss event or Kubernetes status condition yet.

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

- The bundle passed patch and reconnect tests on amd64 glibc 2.12 with
  official OpenJDK 17 through 27, amd64 musl with Temurin 17, and native
  arm64 glibc 2.17 with official OpenJDK 17 through 27. Native arm64 musl
  passed with Alpine OpenJDK 17, 21, and 25. Other vendors, musl releases,
  and deployment configurations remain untested.
- Mount policy can make the target bind mount `noexec` even when the host
  source passes NRI's check. A missing bootstrap or wrong CPU architecture
  can still fail before `Agent_OnLoad` runs.
- Startup and live Attach are distinct coverage states. A live-attached JVM
  has already loaded classes before observation began.
- Class-origin trust requires a native source profile for the exact JDK
  binaries. The arm64 lab profile covers one Ubuntu OpenJDK 21 package
  revision; the official OpenJDK 21.0.2 archive did not match it. Method and
  inventory coverage can still work without that profile.
- The current lab matrix covers Temurin JDK 17 through 27 on one Linux worker,
  plus selected Kubernetes cases. A disposable two-Pod test confirmed that
  a custom host directory is writable from an Agent-style Pod and visible
  read-only from an NRI-style Pod on the same node. The matrix does not cover
  every vendor, libc, architecture, JVM option, or mount layout.
- The three-file bundle passed Kubernetes NRI startup, class inventory, and
  method markers on both libc families on native arm64 K3s. Broader
  class-origin trust remains a release gate: provide verified native source
  profiles per supported JDK build and test lower-trust enforcement outcomes.

## Code and test entry points

- NRI adjustment: `contrib/tetragon-rthooks/cmd/setup/nri.go`
- Java sensor and live Attach: `pkg/sensors/java/java_linux.go`
- Agent control protocol: `pkg/javaagent/server_linux.go`
- Native JVMTI lifecycle: `pkg/javaattach/agent/jvmti_agent.c`
- Libc-neutral JVMTI entry point: `pkg/javaattach/agent/bootstrap.c`
- Real JVM patch and reconnect tests: `pkg/javaagent/patch_integration_linux_test.go`
- Real live Attach test: `pkg/sensors/java/live_attach_lab_linux_test.go`
