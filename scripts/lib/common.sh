# shellcheck shell=bash
# Sourced by scripts/setup, scripts/test and scripts/lint. Not executable.

cd "$(dirname "${BASH_SOURCE[0]}")/../.." || exit 1

# golangci-lint, built by scripts/setup and run by scripts/lint. ci.yml
# installs the same version as a prebuilt binary.
GOLANGCI_LINT_VERSION=v2.16.0

# golangci_lint_dir: the directory scripts/setup builds golangci-lint into for
# the go that runs in this module. golangci-lint refuses a module newer than its
# build, and one directory per go version lets worktrees on different go
# versions each keep their build instead of replacing one shared binary.
golangci_lint_dir() {
  echo "${XDG_CACHE_HOME:-$HOME/.cache}/meltkit/golangci-lint/${GOLANGCI_LINT_VERSION}-$(go env GOVERSION)"
}

step() { printf '\n==> %s\n' "$*"; }
