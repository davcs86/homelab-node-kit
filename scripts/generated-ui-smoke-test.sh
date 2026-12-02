#!/usr/bin/env bash
# generated-ui-smoke.sh must refuse a git work tree and write nothing there.
set -euo pipefail

SCRIPT="$(cd "$(dirname "$0")" && pwd)/generated-ui-smoke.sh"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

mkdir -p "$WORK/tenant/ui"
printf '{"name": "t-ui"}\n' >"$WORK/tenant/ui/package.json"
git -C "$WORK/tenant" init -q
before="$(cd "$WORK/tenant" && find . -path ./.git -prune -o -type f -print0 | sort -z | xargs -0 sha256sum)"

if out="$("$SCRIPT" "$WORK/tenant" 2>&1)"; then
  echo "FAIL the script ran on a git work tree" >&2
  exit 1
fi
grep -q "git work tree" <<<"$out" || { echo "FAIL unclear refusal: $out" >&2; exit 1; }
after="$(cd "$WORK/tenant" && find . -path ./.git -prune -o -type f -print0 | sort -z | xargs -0 sha256sum)"
[ "$before" = "$after" ] || { echo "FAIL the refused run changed files" >&2; exit 1; }
[ ! -e "$WORK/tenant/ui/.kit-packages" ] || { echo "FAIL the refused run packed into the tenant" >&2; exit 1; }
echo "PASS generated-ui-smoke.sh refuses a git work tree and writes nothing"
