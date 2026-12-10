#!/usr/bin/env bash
# Convenience wrapper: builds with make.
set -eu
cd "$(dirname "$0")"
make -j"$(nproc 2>/dev/null || echo 1)" "$@"
