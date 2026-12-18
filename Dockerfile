# This Dockerfile can be used to compile natively on amd64 and cross-compile on
# amd64 for arm64.
#
# It can technically build natively on arm64 and cross-compile on arm64 for
# amd64 but the steps involving the gcc cross compiler might need rework. It's
# assumed that if [ $BUILDARCH != $TARGETARCH ] we are cross-compiling from
# amd64 to arm64
#
# For help on Docker cross compilation see the following blogpost:
# https://www.docker.com/blog/faster-multi-platform-builds-dockerfile-cross-compilation-guide/

# First builder (cross-)compile the BPF programs
FROM --platform=$BUILDPLATFORM quay.io/cilium/clang:969f95f8ef7923af36bf657ba6d4c65691f56882@sha256:ff83e52d3ea150b3d93e4ae40ae86620003ac3f6d91fe6e939dcc95469f83ff2 AS bpf-builder
WORKDIR /go/src/github.com/cilium/tetragon
RUN apt-get update && apt-get install -y linux-libc-dev gzip ccache
COPY . ./
ARG TARGETARCH
ARG COMPRESS_BPF
RUN --mount=type=cache,target=/root/.cache/ccache \ 
    make tetragon-bpf LOCAL_CLANG=1 TARGET_ARCH=$TARGETARCH DEBUG=$DEBUG CLANG="ccache clang"
RUN if [ "$COMPRESS_BPF" = "gzip" ]; then gzip bpf/objs/*.o; fi

# Second builder (cross-)compile tetragon and tetra
FROM --platform=$BUILDPLATFORM docker.io/library/golang:1.27.4@sha256:08bcb99a38f85a265f9a93d1d3323e2440eec333380f3ea26ee0dec9264bb41c AS tetragon-builder
WORKDIR /go/src/github.com/cilium/tetragon
ARG TETRAGON_VERSION TARGETARCH
COPY . .
RUN --mount=type=cache,target=/go/pkg/mod \ 
    --mount=type=cache,target=/root/.cache/go-build \
    make VERSION=$TETRAGON_VERSION TARGET_ARCH=$TARGETARCH tetragon tetra

# JDK headers are independent of the C library used to build the JVMTI agent.
# Keep this stage on amd64: the arm64 agent is cross-compiled below.
FROM --platform=linux/amd64 ubuntu:20.04 AS java-agent-headers
RUN apt-get update && apt-get install -y --no-install-recommends openjdk-17-jdk-headless

# aarch64 glibc starts at 2.17, which the Ubuntu 20.04 cross toolchain targets.
FROM java-agent-headers AS java-agent-builder-arm64
WORKDIR /src/tetragon
RUN apt-get update && apt-get install -y --no-install-recommends make gcc-aarch64-linux-gnu binutils-aarch64-linux-gnu libc6-dev-arm64-cross
COPY jvmti ./jvmti
COPY pkg/javaattach/agent ./pkg/javaattach/agent
RUN make -C pkg/javaattach/agent CC=aarch64-linux-gnu-gcc OUT=tetragon-jvmti-glibc.so && \
    aarch64-linux-gnu-gcc -O2 -fPIC -shared -nostdlib -Wall -Wextra -Werror -o pkg/javaattach/agent/tetragon-jvmti.so pkg/javaattach/agent/bootstrap.c && \
    max=$(aarch64-linux-gnu-readelf --version-info pkg/javaattach/agent/tetragon-jvmti-glibc.so | grep -oE 'GLIBC_[0-9]+(\.[0-9]+)+' | sort -Vu | tail -1) && \
    test -n "$max" && \
    test "$(printf '%s\n%s\n' "$max" GLIBC_2.17 | sort -Vu | tail -1)" = GLIBC_2.17

# Build x64 against a glibc 2.12 sysroot. Before glibc 2.17,
# clock_gettime is supplied by librt rather than libc.
FROM --platform=linux/amd64 quay.io/pypa/manylinux2010_x86_64@sha256:3b5eb5ab9bc73b93740ae4eda9962078951cd3bb7efe837b770360e78c7366fb AS java-agent-builder-amd64
WORKDIR /src/tetragon
COPY --from=java-agent-headers /usr/lib/jvm/java-17-openjdk-amd64/include /opt/jdk17/include
COPY jvmti ./jvmti
COPY pkg/javaattach/agent ./pkg/javaattach/agent
RUN make -C pkg/javaattach/agent JAVA_HOME=/opt/jdk17 CC=gcc OUT=tetragon-jvmti-glibc.so LDFLAGS="-shared -pthread -lrt" && \
    gcc -O2 -fPIC -shared -nostdlib -Wall -Wextra -Werror -o pkg/javaattach/agent/tetragon-jvmti.so pkg/javaattach/agent/bootstrap.c && \
    max=$(readelf --version-info pkg/javaattach/agent/tetragon-jvmti-glibc.so | grep -oE 'GLIBC_[0-9]+(\.[0-9]+)+' | sort -Vu | tail -1) && \
    test -n "$max" && \
    test "$(printf '%s\n%s\n' "$max" GLIBC_2.12 | sort -Vu | tail -1)" = GLIBC_2.12

# Select the architecture's glibc library and bootstrap.
FROM java-agent-builder-${TARGETARCH} AS java-agent-builder

# Build the implementation linked to musl on the target architecture. The
# release Buildx workflows register arm64 QEMU for the arm64 image build.
FROM docker.io/library/alpine:3.24.4@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf AS java-agent-musl-builder
WORKDIR /src/tetragon
RUN apk add --no-cache build-base linux-headers
COPY --from=java-agent-headers /usr/lib/jvm/java-17-openjdk-amd64/include /opt/jdk17/include
COPY jvmti ./jvmti
COPY pkg/javaattach/agent ./pkg/javaattach/agent
RUN make -C pkg/javaattach/agent JAVA_HOME=/opt/jdk17 CC=gcc OUT=tetragon-jvmti-musl.so && \
    ! readelf -d pkg/javaattach/agent/tetragon-jvmti-musl.so | grep -q 'libc.so.6'

# Third builder (cross-)compile a stripped gops
FROM --platform=$BUILDPLATFORM docker.io/library/golang:1.27.4-alpine@sha256:0a5f7fe796599ff487605987432e7619ae45beeb2fba4c2ce0b907879932aebf AS gops
ARG TARGETARCH
RUN apk add --no-cache git \
# renovate: datasource=github-releases depName=google/gops
 && git clone --depth 1 --branch v0.3.29 https://github.com/google/gops /gops \
 && cd /gops \
 && GOARCH=$TARGETARCH go build -ldflags="-s -w" .

# This builder (cross-)compile a stripped static version of bpftool.
# This step was kept because the downloaded version includes LLVM libs with the
# disassembler that makes the static binary grow from ~2Mo to ~30Mo.
FROM --platform=$BUILDPLATFORM quay.io/cilium/clang:969f95f8ef7923af36bf657ba6d4c65691f56882@sha256:ff83e52d3ea150b3d93e4ae40ae86620003ac3f6d91fe6e939dcc95469f83ff2 AS bpftool-builder
WORKDIR /bpftool
ARG TARGETARCH BUILDARCH
RUN if [ $BUILDARCH != $TARGETARCH ]; \
    then apt-get update && echo "Types: deb\n\
URIs: http://archive.ubuntu.com/ubuntu/\n\
Suites: noble noble-updates noble-backports\n\
Components: main universe restricted multiverse\n\
Architectures: amd64\n\
Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg\n\
\n\
Types: deb\n\
URIs: http://archive.ubuntu.com/ubuntu/\n\
Suites: noble-security\n\
Components: main universe restricted multiverse\n\
Architectures: amd64\n\
Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg\n\
\n\
Types: deb\n\
URIs: http://ports.ubuntu.com/\n\
Suites: noble noble-updates noble-backports noble-security\n\
Components: main universe restricted multiverse\n\
Architectures: arm64\n\
Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg" > /etc/apt/sources.list.d/ubuntu.sources \
    && dpkg --add-architecture arm64; fi
RUN if [ $BUILDARCH != $TARGETARCH ]; \
    then apt-get update && apt-get install -y curl git llvm gcc pkg-config zlib1g-dev libelf-dev libelf-dev:arm64 libcap-dev:arm64 libssl-dev libssl-dev:arm64 crossbuild-essential-$TARGETARCH; \
    else apt-get update && apt-get install -y curl git llvm gcc pkg-config zlib1g-dev libelf-dev libcap-dev libssl-dev; fi
# renovate: datasource=github-releases depName=libbpf/bpftool
ARG BPFTOOL_TAG=v7.8.1
RUN git clone https://github.com/libbpf/bpftool.git . && git checkout ${BPFTOOL_TAG} && git submodule update --init --recursive
RUN if [ $BUILDARCH != $TARGETARCH ]; \
    then make -C src EXTRA_CFLAGS=--static CC=aarch64-linux-gnu-gcc -j $(nproc) && aarch64-linux-gnu-strip src/bpftool; \
    else make -C src EXTRA_CFLAGS=--static -j $(nproc) && strip src/bpftool; fi

# This stage downloads a stripped static version of bpftool with LLVM disassembler
FROM --platform=$BUILDPLATFORM quay.io/cilium/alpine-curl@sha256:408430f548a8390089b9b83020148b0ef80b0be1beb41a98a8bfe036709c196e AS bpftool-downloader
ARG TARGETARCH
# renovate: datasource=github-releases depName=libbpf/bpftool
ARG BPFTOOL_TAG=v7.8.1
RUN curl -L https://github.com/libbpf/bpftool/releases/download/${BPFTOOL_TAG}/bpftool-${BPFTOOL_TAG}-${TARGETARCH}.tar.gz | tar xz && chmod +x bpftool

# Get bash-completion manifests and generate tetra CLI bash
# autocompletions (we don't want all bash-completions in the base-build)
FROM docker.io/library/alpine:3.24.4@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf AS cli-autocomplete
COPY --from=tetragon-builder /go/src/github.com/cilium/tetragon/tetra /usr/bin/
RUN apk add --no-cache bash-completion && \
    tetra completion bash > /etc/bash_completion.d/tetra && \
    chmod a+r /etc/bash_completion.d/tetra

# Almost final step runs on target platform (might need emulation) and
# retrieves (cross-)compiled binaries from builders
FROM docker.io/library/alpine:3.24.4@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf AS base-build
RUN apk add --no-cache iproute2
RUN mkdir /var/lib/tetragon/ && mkdir -p /usr/lib/tetragon && \
    mkdir -p /etc/tetragon/tetragon.conf.d/ && \
    mkdir -p /etc/tetragon/tetragon.tp.d/ && \
    apk add --no-cache --update bash
COPY --from=tetragon-builder /go/src/github.com/cilium/tetragon/tetragon /usr/bin/
COPY --from=tetragon-builder /go/src/github.com/cilium/tetragon/tetra /usr/bin/
COPY --from=java-agent-builder /src/tetragon/pkg/javaattach/agent/tetragon-jvmti.so /usr/lib/tetragon/
COPY --from=java-agent-builder /src/tetragon/pkg/javaattach/agent/tetragon-jvmti-glibc.so /usr/lib/tetragon/
COPY --from=java-agent-musl-builder /src/tetragon/pkg/javaattach/agent/tetragon-jvmti-musl.so /usr/lib/tetragon/
COPY --from=gops /gops/gops /usr/bin/
COPY --from=bpf-builder /go/src/github.com/cilium/tetragon/bpf/objs/* /var/lib/tetragon/
COPY --from=cli-autocomplete /etc/bash/bash_completion.sh /etc/bash/bash_completion.sh
COPY --from=cli-autocomplete /etc/bash_completion.d/000_bash_completion_compat.bash /etc/bash_completion.d/000_bash_completion_compat.bash
COPY --from=cli-autocomplete /etc/bash_completion.d/tetra /etc/bash_completion.d/tetra
COPY --from=cli-autocomplete /usr/share/bash-completion/bash_completion /usr/share/bash-completion/bash_completion
COPY --from=cli-autocomplete /usr/share/bash-completion/completions/ip /usr/share/bash-completion/completions/ip
ENTRYPOINT ["/usr/bin/tetragon"]

# This target only builds with the `--target release` option and reduces the
# size of the final image with a static build of bpftool without the LLVM
# disassembler
FROM base-build AS release
COPY --from=bpftool-builder bpftool/src/bpftool /usr/bin/bpftool

FROM base-build
COPY --from=bpftool-downloader /bpftool /usr/bin/bpftool
