#!/usr/bin/env bash
# One step of a kit release, resumable on its commit: an artefact this version already has is skipped when it is this
# commit's and refused, with nothing written, when it is another's. Needs GITHUB_SHA and GITHUB_REPOSITORY.
set -euo pipefail
shopt -s inherit_errexit

usage() {
  echo "usage: release.sh verify <version> | tag <tag> | image <image> | npm <package-dir> <version>" >&2
  exit 2
}

sha="${GITHUB_SHA:?GITHUB_SHA is unset}"
repo="${GITHUB_REPOSITORY:?GITHUB_REPOSITORY is unset}"

note() {
  echo "$1"
  if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then echo "- $1" >>"$GITHUB_STEP_SUMMARY"; fi
}

fail() {
  echo "::error::release: $1" >&2
  exit 1
}

# tag_state prints absent or here, and fails when the tag names another commit.
tag_state() {
  local at
  at="$(gh api "repos/${repo}/git/matching-refs/tags/$1" --jq "map(select(.ref == \"refs/tags/$1\")) | .[0].object.sha // \"\"")"
  case "$at" in
    "") echo absent ;;
    "$sha") echo here ;;
    *) fail "tag $1 exists at $at, not $sha" ;;
  esac
}

# image_state prints absent or here, and fails when the tag holds another revision or the registry cannot answer.
image_state() {
  local out rev
  if out="$(docker pull --quiet "$1" 2>&1)"; then
    rev="$(docker inspect --format '{{index .Config.Labels "org.opencontainers.image.revision"}}' "$1")"
    if [ "$rev" = "$sha" ]; then
      echo here
      return
    fi
    fail "$1 exists with revision ${rev:-none}, not $sha; a pushed tag is never overwritten"
  fi
  if grep -qiE 'manifest unknown|not found' <<<"$out"; then
    echo absent
    return
  fi
  fail "cannot tell whether $1 exists: $out"
}

# npm_state prints absent or here for <name>@<version>, and fails when another commit published it.
npm_state() {
  local out head
  if ! out="$(npm view "$1@$2" version gitHead --json 2>&1)"; then
    if grep -q E404 <<<"$out"; then
      echo absent
      return
    fi
    fail "cannot tell whether $1@$2 is published: $out"
  fi
  if [ -z "$out" ]; then
    echo absent
    return
  fi
  head="$(node -e 'let s = ""; process.stdin.on("data", (d) => (s += d)).on("end", () => console.log(JSON.parse(s).gitHead ?? ""))' <<<"$out")"
  if [ "$head" = "$sha" ]; then
    echo here
    return
  fi
  fail "$1@$2 is published from ${head:-an unrecorded commit}, not $sha"
}

case "${1:-}" in
  verify)
    [ $# -eq 2 ] || usage
    version="$2"
    [[ "$version" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]] || fail "version $version is not vX.Y.Z or vX.Y.Z-<suffix>"
    [ "${GITHUB_REF:-}" = refs/heads/main ] || fail "a release runs on main, not ${GITHUB_REF:-an unknown ref}"
    green="$(gh api "repos/${repo}/actions/workflows/ci.yml/runs?head_sha=${sha}&branch=main&event=push&status=success" --jq .total_count)"
    [ "$green" != 0 ] || fail "no successful ci run on main for $sha"
    for tag in "$version" "go/$version"; do
      state="$(tag_state "$tag")"
      note "tag $tag: $state"
    done
    ;;
  tag)
    [ $# -eq 2 ] || usage
    state="$(tag_state "$2")"
    if [ "$state" = absent ]; then
      gh api "repos/${repo}/git/refs" -f "ref=refs/tags/$2" -f "sha=$sha" --silent
      note "tag $2: created at $sha"
    else
      note "tag $2: already at $sha, skipped"
    fi
    ;;
  image)
    [ $# -eq 2 ] || usage
    state="$(image_state "$2")"
    if [ "$state" = absent ]; then
      docker build -f codegen/Dockerfile --label "org.opencontainers.image.revision=${sha}" -t "$2" .
      docker push "$2"
      note "codegen image: pushed $(docker inspect --format '{{index .RepoDigests 0}}' "$2")"
    else
      note "codegen image: $(docker inspect --format '{{index .RepoDigests 0}}' "$2") already holds $sha, skipped"
    fi
    ;;
  npm)
    [ $# -eq 3 ] || usage
    name="$(node -p 'require(process.argv[1]).name' "$(cd "$2" && pwd)/package.json")"
    state="$(npm_state "$name" "${3#v}")"
    if [ "$state" = absent ]; then
      dist=latest
      if [[ "$3" == *-* ]]; then dist=next; fi
      (cd "$2" && npm publish --tag "$dist")
      note "npm ${name}@${3#v}: published under $dist"
    else
      note "npm ${name}@${3#v}: already published from $sha, skipped"
    fi
    ;;
  *) usage ;;
esac
