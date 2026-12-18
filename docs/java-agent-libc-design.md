<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- Copyright Authors of Tetragon -->

# Native Java agent libc compatibility

## Compatibility target

OpenJDK publishes source and [downloadable JDK binaries](https://jdk.java.net/).
Eclipse Temurin, Amazon Corretto, and Linux packages named `openjdk-17` are
other builds of OpenJDK. Each binary, including one from `jdk.java.net`, has
C library requirements determined by how it was built. OpenJDK's
[build guide](https://github.com/openjdk/jdk17u/blob/master/doc/building.md)
describes using an older glibc sysroot specifically to produce binaries that
run on older Linux systems. There is no single runtime glibc minimum that
applies to every OpenJDK binary.

The supported target is a **JVM binary**, not a container distribution name.
The native JVMTI agent must match the JVM process architecture and C library.
Its required glibc symbols must be available in that process. Tetragon need
not load into an environment where the selected JVM cannot run. There is no
single libc minimum for all Java releases and vendors:

| Published JVM build or target | Linux libc baseline |
| --- | --- |
| OpenJDK binaries from `jdk.java.net` | Check the specific release and architecture |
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

The current Ubuntu 20.04 native build requires at most `GLIBC_2.17` on amd64
and arm64. On amd64, `clock_gettime@GLIBC_2.17` sets that floor; earlier glibc
provided it through `librt`. Thus this build would exclude glibc 2.12 x64
JDK 17 environments that Temurin and Corretto target. If those are in scope,
we need a legacy glibc build or an equivalent verified symbol strategy and
an actual glibc 2.12 JVM test. [clock_gettime history](https://man7.org/linux/man-pages/man2/clock_gettime.2.html).

## Automatic selection at JVM startup

The current NRI `CreateContainer` callback receives image reference and
digest, arguments, environment, and mounts, but no container root filesystem
or libc field. Image names and entrypoints cannot reliably identify the JVM
that a script may later launch. A runtime-specific containerd snapshot lookup
could inspect image files, but would need separate CRI-O support and would
still have to account for mounts that replace the runtime or libraries.

A small native bootstrap is the promising runtime-independent route:

1. Publish one bootstrap `.so` and separate glibc and musl JVMTI `.so` files
   for each supported CPU architecture. Mount them together with the socket.
2. NRI sets one stable `-agentpath` to the bootstrap. It need not infer the
   container's libc or see the final Java executable.
3. During the bootstrap's `Agent_OnLoad`, identify the C library in the
   *running JVM process*, check its version, load the matching implementation,
   and call that implementation's `Agent_OnLoad` with the original VM pointer
   and options. Retain the library handle and forward `Agent_OnUnload`.
4. If there is no compatible implementation, leave Java running and report
   missing startup coverage with the reason. The controller must not treat a
   live Attach later as proof of class-origin coverage from startup.

A disposable x86_64 probe built with `-nostdlib` has no `DT_NEEDED` entry. It
resolves `dlopen` and `dlsym` from the process at load time, then calls the
chosen implementation's `Agent_OnLoad`. It selected glibc in a glibc 2.31
Temurin 17 container and musl in Alpine OpenJDK 17 and Temurin 17 containers.
Alpine with `gcompat` installed still selected musl. The existing real JVM
patch test passed through the bootstrap on glibc. A missing musl library
caused the probe to log the failure and let the JVM start. The probe is in
the lab only; this does not establish portability to glibc 2.12, arm64, or
mixed-libc processes.

The bootstrap itself must load successfully for this fallback to work. A
missing file, wrong CPU architecture, or `noexec` target mount can still make
HotSpot fail before `Agent_OnLoad`. NRI's host-side file and mount checks do
not prove the target mount is executable.

## Current musl blocker

The current native agent compiles against Alpine 3.20 musl with `build-base`,
`linux-headers`, and OpenJDK 17 headers. A real Alpine OpenJDK 17 JVM passed
the new-class patch test. In both that JVM and the official Temurin 17 Alpine
image, applying a patch to an already loaded class segfaulted the JVM, and
the patch reconnect test failed to restore a session. The corresponding
tests passed in the glibc 2.31 container. This is an observed native-agent
portability defect, not merely a missing musl build. Its cause is still
unknown; automatic musl injection cannot be released on the strength of the
bootstrap probe alone.

## Work required before enabling both libc families

- Define the 1.20.2 JVM support matrix, including whether glibc 2.12 x64
  JDK 17 images are in scope. Build in an appropriate sysroot and gate the
  maximum required GLIBC symbol version per architecture.
- Find and fix the musl loaded-class retransformation crash and reconnect
  failure. Re-run startup, live Attach, hooks, patches, inventory, and trust
  tests on both libc families and supported JDK releases.
- Productize the bootstrap with bounded loader behavior, robust libc/version
  identification, clean unload forwarding, and explicit coverage-loss
  reporting. Test missing and incompatible libraries, `gcompat`, multiple
  agents, and unsupported architectures.
- Test the complete NRI mount and `JAVA_TOOL_OPTIONS` path in Kubernetes,
  including wrappers that later execute Java, target `noexec` mounts, and
  Agent restart. Test amd64 and arm64 at runtime.
