#!/usr/bin/env bash
# generated-ui-smoke.sh must refuse, writing nothing, unless it knows the directory is outside any git work tree.
set -euo pipefail

SCRIPT="$(cd "$(dirname "$0")" && pwd)/generated-ui-smoke.sh"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

tenant() {
  mkdir -p "$1/ui"
  printf '{"name": "t-ui"}\n' >"$1/ui/package.json"
}

files() { (cd "$1" && find . -path ./.git -prune -o -type f -print0 | sort -z | xargs -0 sha256sum); }

# refused <case> <dir> [env args]: the script must exit 2, say why, and leave the directory as it was.
refused() {
  local name="$1" dir="$2" before out code=0
  shift 2
  before="$(files "$dir")"
  out="$(env "$@" "$BASH" "$SCRIPT" "$dir" 2>&1)" || code=$?
  [ "$code" -eq 2 ] || { echo "FAIL $name: exit $code, want 2: $out" >&2; exit 1; }
  grep -q "throwaway copy" <<<"$out" || { echo "FAIL $name: unclear refusal: $out" >&2; exit 1; }
  [ "$before" = "$(files "$dir")" ] || { echo "FAIL $name: files changed" >&2; exit 1; }
  [ ! -e "$dir/ui/.kit-packages" ] || { echo "FAIL $name: packed into the tenant" >&2; exit 1; }
  echo "PASS refuses $name"
}

tenant "$WORK/repo"
git -C "$WORK/repo" init -q
refused "a git work tree" "$WORK/repo"

tenant "$WORK/linked"
printf 'gitdir: %s/nowhere\n' "$WORK" >"$WORK/linked/.git"
refused "a .git file (linked worktree)" "$WORK/linked"

mkdir -p "$WORK/outer"
git -C "$WORK/outer" init -q
tenant "$WORK/outer/sub/tenant"
refused "a subdirectory of a repository" "$WORK/outer/sub/tenant"

tenant "$WORK/plain"
nogit="$WORK/bin"
mkdir -p "$nogit"
ln -s "$(command -v dirname)" "$nogit/dirname"
refused "when git is not on PATH" "$WORK/plain" PATH="$nogit"

# Outside any repository, with git present (and pnpm absent), it gets past the check.
withgit="$WORK/bin-git"
mkdir -p "$withgit"
for tool in dirname git env grep; do ln -s "$(command -v "$tool")" "$withgit/$tool"; done
code=0
out="$(env PATH="$withgit" "$BASH" "$SCRIPT" "$WORK/plain" 2>&1)" || code=$?
if [ "$code" -eq 2 ] || grep -q "throwaway copy" <<<"$out"; then
  echo "FAIL a directory outside any repository was refused: $out" >&2
  exit 1
fi
echo "PASS proceeds outside any repository"
