#!/usr/bin/env bash
# Kit CI only: generated-ui-smoke.sh <generated-copy>, never a git work tree. Installs that copy's UI from this
# checkout's packed UI packages; needs Go, pnpm and Chromium (PW_CHROMIUM, else installed here).
set -euo pipefail

KIT="$(cd "$(dirname "$0")/.." && pwd)"
TENANT="$(cd "${1:?usage: generated-ui-smoke.sh <tenant-dir>}" && pwd)"
PACKS="$TENANT/ui/.kit-packages"

# It rewrites ui/package.json and deletes baselines: a throwaway copy only, never a tenant's repository.
if git -C "$TENANT" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  echo "generated-ui-smoke.sh: $TENANT is in a git work tree; it runs only on a throwaway copy (kit CI)." >&2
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

cd "$TENANT/ui"
pnpm install --no-frozen-lockfile
[ -n "${PW_CHROMIUM:-}" ] || pnpm exec playwright install --with-deps chromium
pnpm check
bash ../scripts/ui-e2e.sh

# No baselines ship with the kit: writing them once proves the visual configuration runs.
bash ../scripts/ui-e2e.sh visual --update-snapshots
for project in light dark phone-light phone-dark; do
  for page in login home account; do
    [ -s "e2e/visual/__screenshots__/$project/$page.png" ] || { echo "no $project/$page.png baseline" >&2; exit 1; }
  done
done
rm -rf e2e/visual/__screenshots__
echo "PASS the generated UI builds, passes its end-to-end tests and writes visual baselines"
