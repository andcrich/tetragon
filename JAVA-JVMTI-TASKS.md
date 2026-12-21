# Java JVMTI release task list

Status checked 21 December 2026 for `andcrich/java-attachment`. See
[Java agent attachment status](docs/java-agent-attachment-status.md) for the
mechanisms, test matrix, and coverage limits. This list tracks the remaining
release decisions; it does not treat an attached JVM as proof of full coverage.

| Item | Status | Evidence or remaining work |
| --- | --- | --- |
| Startup attachment | Implemented and lab tested | NRI mounts the native bundle and adds `-agentpath` through `JAVA_TOOL_OPTIONS`. A native arm64 K3s test covered glibc and musl Pods, including Java started through a shell wrapper. Startup policy handoff waits for all matching policies. |
| Live Attach and reconnect | Implemented and lab tested | Running glibc and musl JVMs attached on amd64 and native arm64. Disabled Attach and `noexec` target `/tmp` failed without killing the JVM. Late attachment cannot recover earlier class loads. |
| Native libc support | Implemented for the tested matrix | The bundle selects glibc or musl in the JVM. Official OpenJDK 17 through 27 passed patch and reconnect tests on amd64 glibc 2.12 and native arm64 glibc 2.17. Selected musl JVMs passed on both architectures. Other vendors and mount layouts need release acceptance coverage. |
| Class inventory and method events | Implemented and lab tested | Native arm64 K3s exported class inventory and BPF-backed method events from startup-injected glibc and musl JVMs. Default chart export includes both Java event types. Live Attach inventory starts only at attach time. |
| Java class patches | Implemented; lifecycle decision open | Startup and live retransformation tests passed. Removing a policy stops future patch rules but leaves installed bytes in loaded classes. Decide whether this is the 1.20.2 contract or whether rollback is required. |
| Class-origin trust | Experimental, disabled by default | `java.trust` policies require `--java-class-trust-experimental=true` or the Helm equivalent. One exact Ubuntu OpenJDK 21 arm64 build was profiled and armed in native K3s; other binaries can fail closed for trust while inventory and method coverage continue. Broader exact profiles and lower-trust enforcement acceptance remain to do. |
| IPA application model schema | Local commit prepared | IPA `v1.20.2` branch `andcrich/java-inventory-1.20.2` adds Java inventory at field 17 with generated bindings. The Enterprise application model producer has not been wired to this field. |
| OSS review integration | To do | Compare and integrate the 98-commit branch with current OSS main, then run CI and prepare a reviewable PR. The branch was 291 commits behind current upstream main on 21 December 2026. |

Do not promote class-origin trust to supported status based solely on a successful
agent attach or a class-name match. Source evidence, definition identity, and
publication need to be verified for each exact JDK build under test.
