#!/bin/bash
# Installs the Linux-side toolchain used by the benchmark generators (Ubuntu 24.04).
set -e
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y build-essential clang lld cmake ninja-build pkg-config git curl ca-certificates \
  gcc-aarch64-linux-gnu g++-aarch64-linux-gnu gcc-arm-linux-gnueabihf g++-arm-linux-gnueabihf \
  gcc-i686-linux-gnu g++-i686-linux-gnu mingw-w64 golang-go rustc cargo upx-ucl \
  yara libyara-dev zip unzip squashfs-tools xz-utils bzip2 zlib1g-dev libzstd-dev liblz4-dev liblzma-dev libsqlite3-dev \
  qemu-user-static perl python3-pip python3-venv openjdk-17-jdk-headless dpkg-dev rpm binutils-aarch64-linux-gnu \
  binutils-arm-linux-gnueabihf libgmp-dev autoconf automake libtool gettext texinfo bison flex nasm yasm tar gzip patch
echo SETUP_DONE
