#!/usr/bin/env bash
# Exercises release.sh's decisions against fake gh, docker and npm: nothing reaches a registry, npm or GitHub.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/bin" "$work/pkg"
echo '{"name": "@example/pkg"}' >"$work/pkg/package.json"
export CALLS="$work/calls" GITHUB_SHA=1111111111111111111111111111111111111111 GITHUB_REPOSITORY=example/kit
other=2222222222222222222222222222222222222222

cat >"$work/bin/gh" <<'EOF'
#!/usr/bin/env bash
echo "gh $*" >>"$CALLS"
if [ -n "${FAKE_GH_FAIL:-}" ]; then echo "HTTP 500" >&2; exit 1; fi
case "$*" in
  *matching-refs*) printf '%s\n' "${FAKE_TAG_AT:-}" ;;
  *actions/workflows*) printf '%s\n' "${FAKE_GREEN:-1}" ;;
esac
EOF
cat >"$work/bin/docker" <<'EOF'
#!/usr/bin/env bash
echo "docker $*" >>"$CALLS"
case "$1" in
  pull)
    case "$FAKE_IMAGE" in
      absent) echo "Error response from daemon: manifest unknown" >&2; exit 1 ;;
      error) echo "Error response from daemon: denied" >&2; exit 1 ;;
    esac ;;
  inspect) if [[ "$*" == *RepoDigests* ]]; then echo "image@sha256:0"; else echo "$FAKE_IMAGE"; fi ;;
esac
EOF
cat >"$work/bin/npm" <<'EOF'
#!/usr/bin/env bash
echo "npm $*" >>"$CALLS"
if [ "$1" = view ]; then
  case "$FAKE_NPM" in
    no-package) echo "npm error code E404" >&2; exit 1 ;;
    no-version) ;;
    error) echo "npm error code ETIMEDOUT" >&2; exit 1 ;;
    *) printf '{"version": "1.2.3", "gitHead": "%s"}\n' "$FAKE_NPM" ;;
  esac
fi
EOF
chmod +x "$work/bin/"*
export PATH="$work/bin:$PATH"

failures=0
# expect <case> <exit status> <write the run must make, or -> <release.sh arguments...>
expect() {
  local name="$1" want="$2" write="$3" got=0
  shift 3
  : >"$CALLS"
  (cd "$work" && "$here/release.sh" "$@") >"$work/out" 2>&1 || got=$?
  local wrote
  wrote="$(grep -E '^(gh api repos/[^ ]+/git/refs |docker push|npm publish)' "$CALLS" || true)"
  if [ "$got" != "$want" ]; then
    echo "FAIL: $name: exit $got, want $want"; cat "$work/out"; failures=$((failures + 1))
  elif [ "$write" = - ] && [ -n "$wrote" ]; then
    echo "FAIL: $name: wrote $wrote"; failures=$((failures + 1))
  elif [ "$write" != - ] && ! grep -qF -- "$write" <<<"$wrote"; then
    echo "FAIL: $name: did not write $write (wrote: ${wrote:-nothing})"; failures=$((failures + 1))
  else
    echo "PASS: $name"
  fi
}

export GITHUB_REF=refs/heads/main FAKE_TAG_AT="" FAKE_GREEN=1
expect "verify: a new version on main with green CI" 0 - verify v1.2.3
expect "verify: a version that is not vX.Y.Z" 1 - verify 1.2.3
GITHUB_REF=refs/heads/other expect "verify: not on main" 1 - verify v1.2.3
FAKE_GREEN=0 expect "verify: no green CI for the commit" 1 - verify v1.2.3
FAKE_TAG_AT=$GITHUB_SHA expect "verify: tags of this commit (a resumed run)" 0 - verify v1.2.3
FAKE_TAG_AT=$other expect "verify: a tag of another commit" 1 - verify v1.2.3

expect "tag: absent is created" 0 "gh api repos/example/kit/git/refs -f ref=refs/tags/v1.2.3 -f sha=$GITHUB_SHA" tag v1.2.3
FAKE_TAG_AT=$GITHUB_SHA expect "tag: already this commit's is skipped" 0 - tag v1.2.3
FAKE_TAG_AT=$other expect "tag: another commit's is refused" 1 - tag v1.2.3
FAKE_GH_FAIL=1 expect "tag: GitHub cannot answer" 1 - tag v1.2.3

FAKE_IMAGE=absent expect "image: absent is built and pushed" 0 "docker push example/codegen:v1.2.3" image example/codegen:v1.2.3
FAKE_IMAGE=$GITHUB_SHA expect "image: already this commit's is skipped" 0 - image example/codegen:v1.2.3
FAKE_IMAGE=$other expect "image: another revision is never overwritten" 1 - image example/codegen:v1.2.3
FAKE_IMAGE="" expect "image: a tag without a revision label is refused" 1 - image example/codegen:v1.2.3
FAKE_IMAGE=error expect "image: the registry cannot answer" 1 - image example/codegen:v1.2.3

FAKE_NPM=no-package expect "npm: a package never published is published" 0 "npm publish --tag latest" npm pkg v1.2.3
FAKE_NPM=no-version expect "npm: a new version is published" 0 "npm publish --tag latest" npm pkg v1.2.3
FAKE_NPM=no-version expect "npm: a pre-release goes under next" 0 "npm publish --tag next" npm pkg v1.2.3-rc.1
FAKE_NPM=$GITHUB_SHA expect "npm: already published from this commit is skipped" 0 - npm pkg v1.2.3
FAKE_NPM=$other expect "npm: published from another commit is refused" 1 - npm pkg v1.2.3
FAKE_NPM=error expect "npm: the registry cannot answer" 1 - npm pkg v1.2.3

if [ "$failures" -gt 0 ]; then
  echo "$failures release.sh case(s) failed"
  exit 1
fi
