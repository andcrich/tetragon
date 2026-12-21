<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- Copyright Authors of Tetragon -->

# Native Java agent libc compatibility

## Compatibility target

The supported target is a **JVM binary**, not a container distribution name.
The native JVMTI agent must match the JVM process architecture and C library.
Its required glibc symbols must be available in that process. Tetragon need
not load into an environment where the selected JVM cannot run. There is no
single libc minimum for all Java releases and vendors:

| Published JVM build or target | Linux libc baseline |
| --- | --- |
| Temurin 17, x64 | glibc 2.12 build environment |
| Temurin 20+, x64 | glibc 2.17 build environment |
| Temurin, aarch64 | glibc 2.17 build environment |
| Corretto 17, x86_64 | glibc 2.12 target |
| Corretto 17, aarch64 | glibc 2.17 target |
| Temurin and Corretto Alpine builds | musl; separate JVM artifacts |

Sources: [Temurin build matrix](https://github.com/adoptium/temurin-build/blob/master/FAQ.md),
[Corretto 17 target platforms](https://github.com/corretto/corretto-17/blob/develop/CHANGELOG.md?plain=1),
[Temurin Alpine image description](https://github.com/docker-library/docs/blob/master/eclipse-temurin/README.md).
These are vendor-specific baselines, not a promise that every old operating
system is in Tetragon's support scope. The 1.20.2 support matrix must name
JVM version, vendor, architecture, libc family, and minimum libc version.

The Dockerfile builds amd64 against a pinned glibc 2.12 sysroot and links
`librt`, which provided `clock_gettime` before glibc 2.17. Its highest
required glibc symbol is `GLIBC_2.3.2`. The arm64 implementation requires no
symbol newer than `GLIBC_2.17`. [clock_gettime history](https://man7.org/linux/man-pages/man2/clock_gettime.2.html).

A real glibc 2.12 container passed patch and reconnect tests with official
OpenJDK 17 through 27 using the agent built from the same source. The exact
Dockerfile bundle passed on amd64 glibc 2.12 with OpenJDK 17 through 27, amd64
Alpine musl with Temurin 17, and under arm64 emulation with Temurin 17 glibc
and Alpine OpenJDK 17 musl. Those emulated tests exercise real JVMs but do
not measure performance or kernel behavior on native arm64 hardware.

A native GCP `t2a-standard-4` arm64 VM (Ubuntu 24.04, kernel
`7.0.0-1021-gcp`) built the Dockerfile bundle and ran SHA-256-verified
official OpenJDK aarch64 17 through 27. The real patch and reconnect tests
passed on the host's glibc 2.39 and in an arm64 glibc 2.17 container for
every release. Alpine 3.24 OpenJDK 17, 21, and 25 passed the same tests with
musl. The packaged bootstrap also passed on Alpine OpenJDK 17 with `gcompat`.
The JDK 21 class inventory test passed through the native producer, shared
ring, and Go consumer. These are functional and ABI checks on native arm64;
they do not establish performance or compatibility with every kernel, JVM
build, or container configuration.

A native arm64 K3s deployment with containerd NRI passed startup injection,
class inventory, and BPF method events for Temurin 17 glibc and Alpine
OpenJDK 17 musl Pods. Class-origin trust could not enroll: the native source
collector has an exact x86-64 JDK profile but no arm64 profile. Tetragon now
rejects arm64 class-origin trust policies at load time so method and
inventory policies can continue to operate.

## Automatic selection at JVM startup

The current NRI `CreateContainer` callback receives image reference and
digest, arguments, environment, and mounts, but no container root filesystem
or libc field. Image names and entrypoints cannot reliably identify the JVM
that a script may later launch. A runtime-specific containerd snapshot lookup
could inspect image files, but would need separate CRI-O support and would
still have to account for mounts that replace the runtime or libraries.

A libc-neutral bootstrap now implements runtime selection:

1. Publish one bootstrap `.so` and separate glibc and musl JVMTI `.so` files
   for each supported CPU architecture. Mount them together with the socket.
2. NRI sets one stable `-agentpath` to the bootstrap. It need not infer the
   container's libc or see the final Java executable.
3. During `Agent_OnLoad`, the bootstrap looks for glibc in the *running JVM
   process*, finds the sibling implementation relative to its own path, and
   forwards the original VM pointer and options. It also forwards
   `Agent_OnAttach` and `Agent_OnUnload`.
4. If the matching implementation cannot load, the bootstrap logs a failure
   and leaves Java running. The controller must report missing startup
   coverage; live Attach does not restore class-origin coverage from startup.

Both architecture builds of the bootstrap have no `DT_NEEDED` entry. NRI
checks the three host files before injecting `JAVA_TOOL_OPTIONS`. A marker
export in the bootstrap lets NRI detect when both implementation files are
missing. The Agent publishes all three with stable inodes, attaches class
marker probes to both implementations, and stages the bundle together for
live Attach. Real amd64 live Attach passed on both glibc 2.12 and musl JVMs,
including a musl JVM in a short-lived Kubernetes Pod.
Native arm64 live Attach passed in both glibc 2.17 and musl containers,
including UID 1000 targets. Reconnect passed for both root targets; the
mapped implementation matched the libc and the JVM stayed alive. With
`-XX:+DisableAttachMechanism` or a `noexec` target `/tmp`, Attach failed
without terminating the JVM.

The bootstrap itself must load successfully for this fallback to work. A
missing file, wrong CPU architecture, or `noexec` target mount can still make
HotSpot fail before `Agent_OnLoad`. NRI's host-side file and mount checks do
not prove the target mount is executable.

## Musl control thread stack

Loaded-class retransformation previously segfaulted an Alpine JVM and the
reconnect test failed. The control thread retained a 64 KiB receive buffer
while calling deep JVMTI paths on musl's small default pthread stack. The
agent now creates that thread with a 4 MiB stack. New and loaded class patches
and reconnect pass on amd64 Temurin Alpine and arm64 Alpine OpenJDK 17.

## Remaining release validation

- Define the 1.20.2 JVM support matrix by vendor, version, architecture, and
  libc. Extend the native arm64 tests to the supported vendor builds and
  container configurations.
- Extend the full Kubernetes NRI mount and `JAVA_TOOL_OPTIONS` path beyond
  the two tested arm64 Pods to wrapper entrypoints, Agent restart, and target
  `noexec` mounts. Method hooks and inventory passed on both libc families.
  Class-origin trust needs verified source profiles for supported JDK builds
  and end-to-end BPF provenance validation.
- Test mixed-libc processes, multiple agents, and unsupported architectures.
  A missing bootstrap, wrong CPU architecture, or target `noexec` mount can
  still abort HotSpot before the bootstrap executes. The controller still
  needs structured coverage-loss reporting.
