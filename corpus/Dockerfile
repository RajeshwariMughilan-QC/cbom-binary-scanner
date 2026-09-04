# Build environment for the evaluation corpus. Runs on Docker so the corpus is
# reproducible independent of host OS/toolchain (this dev machine has neither
# gcc nor clang installed natively — see docs/decisions/0003-engineering-standards.md).
FROM ubuntu:22.04

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    clang \
    cmake \
    ninja-build \
    git \
    python3 \
    perl \
    pkg-config \
    autoconf \
    automake \
    libtool \
    binutils \
    ca-certificates \
    openjdk-17-jdk-headless \
    unzip \
    curl \
    && rm -rf /var/lib/apt/lists/*

# Kotlin compiler (for the Kotlin adjacency-pattern fixtures — see
# corpus/fixtures/kotlin/README.md). Installed via the official release zip
# rather than apt, which doesn't ship a current kotlinc on 22.04.
ARG KOTLIN_VERSION=1.9.24
RUN curl -fsSL -o /tmp/kotlin.zip \
      "https://github.com/JetBrains/kotlin/releases/download/v${KOTLIN_VERSION}/kotlin-compiler-${KOTLIN_VERSION}.zip" \
    && unzip -q /tmp/kotlin.zip -d /opt \
    && rm /tmp/kotlin.zip
ENV PATH="/opt/kotlinc/bin:${PATH}"

WORKDIR /corpus
ENTRYPOINT ["python3", "/corpus/scripts/build_corpus.py"]
