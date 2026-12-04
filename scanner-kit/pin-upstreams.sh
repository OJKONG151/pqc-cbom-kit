#!/usr/bin/env bash
# Resolves live SHA-256 base-image digests and upstream commit hashes
# so you can hand clients a strictly pinned Dockerfile before an engagement.
set -euo pipefail

echo "# Copy these pinned values into your release tag / client build command:"

if command -v docker >/dev/null 2>&1; then
  docker pull python:3.12-slim-bookworm >/dev/null 2>&1 || true
  DIGEST=$(docker inspect --format='{{index .RepoDigests 0}}' python:3.12-slim-bookworm 2>/dev/null || true)
  if [ -n "${DIGEST}" ]; then
    echo "BASE_IMAGE=${DIGEST}"
  else
    echo "# [warn] Could not resolve python:3.12-slim-bookworm digest (offline or Docker daemon stopped)."
  fi
fi

if command -v git >/dev/null 2>&1; then
  THEIA_SHA=$(git ls-remote https://github.com/PQCA/cbomkit-theia.git HEAD 2>/dev/null | awk '{print $1}' || true)
  [ -n "${THEIA_SHA}" ] && echo "CBOMKIT_THEIA_COMMIT=${THEIA_SHA}"
fi
