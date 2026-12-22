#!/usr/bin/env bash
# Builds the holdout image from the pinned upstream commit. Usage: testbed/holdout/vulnerableapp/build.sh
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
COMMIT=e57ee31c704e07bf008e7fb71e769da07a9e6f29          # pinned (holdout prereg §a)
TAG=sergak-testbed/vulnerableapp:e57ee31
WORK="$(mktemp -d)"; trap 'rm -rf "$WORK"' EXIT
git -C "$WORK" init -q repo
git -C "$WORK/repo" fetch -q --depth 1 https://github.com/SasanLabs/VulnerableApp.git "$COMMIT"
test "$(git -C "$WORK/repo" rev-parse FETCH_HEAD)" = "$COMMIT"
mkdir -p "$WORK/ctx/src-archive"
git -C "$WORK/repo" archive FETCH_HEAD | tar -x -C "$WORK/ctx/src-archive"
cp "$HERE/Dockerfile" "$WORK/ctx/Dockerfile"
docker build -q --build-arg UPSTREAM_COMMIT="$COMMIT" -t "$TAG" "$WORK/ctx"
docker image inspect "$TAG" --format 'image id: {{.Id}}  revision: {{index .Config.Labels "org.opencontainers.image.revision"}}'
