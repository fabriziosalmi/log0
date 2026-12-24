#!/usr/bin/env bash
# Unpacks the Linux release tarballs of directory $1 into $2, a build context with their exact
# binaries for deploy/docker/release.Dockerfile.
set -euo pipefail

for pair in amd64:x86_64 arm64:aarch64; do
  dir="$2/${pair%%:*}"
  mkdir -p "${dir}"
  tar -xzf "$1"/log0-*-"${pair##*:}"-unknown-linux-gnu.tar.gz -C "${dir}" --strip-components=1
done
mkdir -p "$2/data"
cp deploy/docker/release.Dockerfile "$2/Dockerfile"
