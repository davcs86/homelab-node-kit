#!/usr/bin/env bash
# Kit CI only, on a copy outside git: generated-ui-smoke.sh <copy> [--legacy-roles|--without-member|--renamed-*].
# Installs its UI from this checkout's packed packages (Go, pnpm, Chromium); a flag edits roles.yaml, restored at exit.
set -euo pipefail

KIT="$(cd "$(dirname "$0")/.." && pwd)"
USAGE="usage: generated-ui-smoke.sh <tenant-dir> [--legacy-roles|--without-member|--renamed-member|--renamed-admin]"
TENANT="$(cd "${1:?$USAGE}" && pwd)"
MODE="${2:-}"
case "$MODE" in "" | --legacy-roles | --without-member | --renamed-member | --renamed-admin) ;; *) echo "$USAGE" >&2; exit 2 ;; esac
LEGACY=""
[ "$MODE" != --legacy-roles ] || LEGACY=1
PACKS="$TENANT/ui/.kit-packages"

# It rewrites ui/package.json and deletes baselines, so it runs only where git positively says "no repository"
# and no .git entry exists up to /; anything else (git missing, an error) refuses.
outside_git() {
  local dir="$1" answer
  while :; do
    [ ! -e "$dir/.git" ] || return 1
    [ "$dir" != / ] || break
    dir="$(dirname "$dir")"
  done
  command -v git >/dev/null 2>&1 || return 1
  if answer="$(env -u GIT_DIR -u GIT_WORK_TREE git -C "$1" rev-parse --is-inside-work-tree 2>&1)"; then
    return 1
  fi
  grep -q "not a git repository" <<<"$answer"
}
if ! outside_git "$TENANT"; then
  echo "generated-ui-smoke.sh: $TENANT may be in a git work tree; it runs only on a throwaway copy (kit CI)." >&2
  echo "In a tenant repository, run the UI tests with: cd ui && pnpm test:e2e" >&2
  exit 2
fi

(cd "$KIT/ui" && pnpm install --frozen-lockfile && pnpm build)
mkdir -p "$PACKS"
for pkg in node-kit-server node-kit-ui; do
  (cd "$KIT/ui/packages/$pkg" && pnpm pack --pack-destination "$PACKS")
done

# Only this copy carries the override; the generated package.json pins the published version.
node - "$TENANT/ui/package.json" "$PACKS" <<'JS'
const fs = require('node:fs');
const [file, packs] = process.argv.slice(2);
const pkg = JSON.parse(fs.readFileSync(file, 'utf8'));
const overrides = {};
for (const tgz of fs.readdirSync(packs)) {
	const name = '@hom3lab/' + tgz.replace(/^hom3lab-/, '').replace(/-\d+\.\d+\.\d+.*\.tgz$/, '');
	overrides[name] = `file:.kit-packages/${tgz}`;
}
pkg.pnpm = { ...pkg.pnpm, overrides };
fs.writeFileSync(file, JSON.stringify(pkg, null, '\t') + '\n');
JS

roles="$TENANT/api/acl/roles.yaml"
# Each mode starts from the generated role set, whatever ran before it.
cp "$roles" "$roles.generated"
trap 'mv -f "$roles.generated" "$roles"' EXIT
case "$MODE" in
  --without-member | --renamed-member)
    grep -q '^  member:' "$roles" || { echo "$MODE: $roles has no member role" >&2; exit 1; }
    if [ "$MODE" = --without-member ]; then sed -i '/^  member:/d' "$roles"; else sed -i 's/^  member:/  viewer:/' "$roles"; fi
    ;;
  --renamed-admin)
    grep -q '^  admin:' "$roles" || { echo "$MODE: $roles has no admin role" >&2; exit 1; }
    sed -i 's/^  admin:/  owner:/' "$roles"
    ;;
esac
if [ -n "$LEGACY" ]; then
  sed -e 's/, nodekit_users:read, nodekit_users:manage//' -e '/^# Scopes/,$d' "$roles" >"$roles.new"
  mv "$roles.new" "$roles"
  if grep -Eq '^[^#]*nodekit_users|^scopes:' "$roles"; then echo "--legacy-roles: could not strip $roles" >&2; exit 1; fi
fi

cd "$TENANT/ui"
pnpm install --no-frozen-lockfile
[ -n "${PW_CHROMIUM:-}" ] || pnpm exec playwright install --with-deps chromium
pnpm check
E2E_LOG="$(mktemp)"
bash ../scripts/ui-e2e.sh | tee "$E2E_LOG"
# The full role set skips nothing; the legacy one skips exactly the user-administration and token tests.
skipped="$(sed -n 's/^SKIPPED \(.*\) -- .*/\1/p' "$E2E_LOG" | sort)"
rm -f "$E2E_LOG"
expected=""
if [ -n "$LEGACY" ]; then
  expected="$(sort <<'EOF'
a11y.spec.ts › light theme › /admin/users passes axe
a11y.spec.ts › light theme › /admin/roles passes axe
a11y.spec.ts › dark theme › /admin/users passes axe
a11y.spec.ts › dark theme › /admin/roles passes axe
admin.spec.ts › an administrator creates, promotes, disables and enables a user
admin.spec.ts › disabling the last administrator shows the lock-out and changes nothing
tokens.spec.ts › a person creates an access token, sees it once, and revokes it
EOF
)"
  # Without local passwords there is no user to create, so that test does not exist.
  if ! grep -Eq '^identity: *\[.*\blocal\b' "$TENANT/nodekit.yaml"; then
    expected="$(grep -v 'creates, promotes' <<<"$expected")"
  fi
fi
# Without a role that lacks user administration, the tests that need one skip: single sign-on's, and, where no
# local account can be the member, the admin test's.
if [ "$MODE" = --without-member ]; then
  if grep -Eq '^identity: *\[.*\bsso\b' "$TENANT/nodekit.yaml"; then
    expected="$(sort <<'EOF'
sso.spec.ts › the provider signs a person in, with a session token the browser did not hold
sso.spec.ts › a callback is spent at its first use: replaying it signs nobody in
sso.spec.ts › a cross-origin POST starts no sign-in and no link, even with the session
EOF
)"
    if grep -Eq '^identity: *\[.*\blocal\b' "$TENANT/nodekit.yaml"; then
      expected="$(sort <<EOF
$expected
sso.spec.ts › a first sign-in under a local username creates nothing and asks to link
sso.spec.ts › linking asks the provider for a fresh sign-in and attaches it to the signed-in user
EOF
)"
    fi
  fi
  if ! grep -Eq '^identity: *\[.*\blocal\b' "$TENANT/nodekit.yaml"; then
    expected="$(sort <<EOF
$expected
admin.spec.ts › without the permission there is no admin navigation and the pages answer 403
EOF
)"
  fi
  expected="$(sed '/^$/d' <<<"$expected")"
fi
if [ "$skipped" != "$expected" ]; then
  echo "skipped tests differ from what this role set allows:" >&2
  diff <(echo "$expected") <(echo "$skipped") >&2 || true
  exit 1
fi

# No baselines ship with the kit: writing them once proves the visual configuration runs.
bash ../scripts/ui-e2e.sh visual --update-snapshots
for project in light dark phone-light phone-dark; do
  for page in login home account; do
    [ -s "e2e/visual/__screenshots__/$project/$page.png" ] || { echo "no $project/$page.png baseline" >&2; exit 1; }
  done
done
rm -rf e2e/visual/__screenshots__
echo "PASS the generated UI builds, passes its end-to-end tests and writes visual baselines"
