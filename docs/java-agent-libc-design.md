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
and Alpine OpenJDK 17 musl. The arm64 tests exercise real JVMs but do not
measure performance or kernel behavior on native arm64 hardware.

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
An earlier disposable selector probe also selected musl with Alpine
`gcompat` installed; the packaged bootstrap has not been rerun with gcompat.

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
  libc. Run the exact bundle across supported JDK releases and on native
  arm64 hardware.
- Run the full Kubernetes NRI mount and `JAVA_TOOL_OPTIONS` path with the
  bundle, including wrapper entrypoints, Agent restart, and target `noexec`
  mounts. Exercise method hooks, inventory, and trust probes on both libc
  families. The native trust collector checks the selected implementation's
  mapped inode but its BPF provenance path has not yet been rerun with this
  bundle.
- Test the packaged bootstrap with `gcompat`, mixed-libc processes, multiple
  agents, and unsupported architectures. A missing bootstrap, wrong CPU
  architecture, or target `noexec` mount can still abort HotSpot before the
  bootstrap executes. The controller still needs structured coverage-loss
  reporting.
