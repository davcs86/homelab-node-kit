#!/usr/bin/env bash
# Runs go/identity/ldap against the platform's pinned directory image (render.go's lldapImage), started and filled by
# the generated tenants' scripts/directory.sh. Needs Go, bash, openssl and a Docker daemon.
set -euo pipefail

KIT="$(cd "$(dirname "$0")/.." && pwd)"
WORK="$(mktemp -d)"
cleanup() {
  [ ! -f "$WORK/directory.sh" ] || bash "$WORK/directory.sh" stop "$WORK/directory"
  rm -rf "$WORK"
}
trap cleanup EXIT

image="$(sed -n 's/^const lldapImage = "\(.*\)"$/\1/p' "$KIT/go/scaffold/render.go")"
[ -n "$image" ] || { echo "no lldapImage in go/scaffold/render.go" >&2; exit 1; }
# The template's only directive is the image.
sed "s|\[\[\.LDAPImage\]\]|${image}|" "$KIT/go/scaffold/templates/api-ldap/kit/scripts/directory.sh.tmpl" >"$WORK/directory.sh"
if grep -q '\[\[' "$WORK/directory.sh"; then echo "directory.sh.tmpl holds another directive" >&2; exit 1; fi

bash "$WORK/directory.sh" start "$WORK/directory" ref
: >"$WORK/directory/people"
chmod 600 "$WORK/directory/people"
for spec in "ana ref ref-editor" "bob ref" "carol ref-editor"; do
  read -r uid groups <<<"$spec"
  # shellcheck disable=SC2086 # the groups are words
  echo "$uid=$(bash "$WORK/directory.sh" person "$WORK/directory" "$uid" $groups)" >>"$WORK/directory/people"
done

out="$(cd "$KIT/go" && NODEKIT_TEST_LDAP="$WORK/directory" go test -count=1 -v -run '^TestPlatformDirectory$' ./identity/ldap 2>&1)" ||
  { echo "$out"; exit 1; }
echo "$out"
if grep -q -e '--- SKIP' -e 'no tests to run' <<<"$out"; then echo "the directory test did not run" >&2; exit 1; fi
echo "PASS the LDAP source against the platform's directory image"
