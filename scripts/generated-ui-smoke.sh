#!/usr/bin/env bash
# Kit CI only: generated-ui-smoke.sh <generated-copy> [--legacy-roles], never a git work tree. Installs that copy's UI
# from this checkout's packed UI packages; needs Go, pnpm and Chromium (PW_CHROMIUM, else installed here).
# --legacy-roles first strips the user-administration permissions and scopes from its roles.yaml: those tests must skip.
set -euo pipefail

KIT="$(cd "$(dirname "$0")/.." && pwd)"
TENANT="$(cd "${1:?usage: generated-ui-smoke.sh <tenant-dir> [--legacy-roles]}" && pwd)"
LEGACY="${2:-}"
[ -z "$LEGACY" ] || [ "$LEGACY" = --legacy-roles ] || { echo "usage: generated-ui-smoke.sh <tenant-dir> [--legacy-roles]" >&2; exit 2; }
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

if [ -n "$LEGACY" ]; then
  roles="$TENANT/api/acl/roles.yaml"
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
