#!/usr/bin/env bash
set -euo pipefail

# The caller supplies a disposable checkout and an absolute package output directory.
pack_dir=${1:?Pass the package output directory}
mkdir -p "$pack_dir"
yarn install --frozen-lockfile --ignore-scripts
(
  cd packages/sysweb3-sentry
  npm ci --ignore-scripts
  npm run build
  npm pack --json --ignore-scripts --pack-destination "$pack_dir" > "$pack_dir/sentry.json"
)
for package in sysweb3-core sysweb3-network sysweb3-utils; do
  yarn --cwd "packages/$package" install --frozen-lockfile --ignore-scripts
done

node scripts/stage-workspace-packages.cjs
(
  cd packages/sysweb3-utils
  npm pack ./dist --json --ignore-scripts --pack-destination "$pack_dir" > "$pack_dir/utils.json"
)

# Source CI uses this checkout's bytes, including on hosts with different gzip implementations.
node - "$pack_dir" <<'NODE'
const fs = require('node:fs');
const path = require('node:path');
const packDir = process.argv[2];
const lockPath = 'packages/sysweb3-keyring/yarn.lock';
const entries = fs.readFileSync(lockPath, 'utf8').split('\n\n');
for (const name of ['sentry', 'utils']) {
  const [pack] = JSON.parse(fs.readFileSync(path.join(packDir, name + '.json')));
  const header = JSON.stringify(pack.name + '@' + pack.version) + ':\n';
  const entry = entries.findIndex(block => block.startsWith(header));
  if (entry < 0) throw new Error('Packed package does not match the keyring lockfile: ' + name);
  const tarball = path.join(packDir, pack.filename);
  entries[entry] = entries[entry]
    .replace(/^  resolved .+$/m, '  resolved ' + JSON.stringify('file:' + tarball + '#' + pack.shasum))
    .replace(/^  integrity .+$/m, '  integrity ' + pack.integrity);
}
fs.writeFileSync(lockPath, entries.join('\n\n'));
NODE
yarn --cwd packages/sysweb3-keyring install --frozen-lockfile --ignore-scripts
node scripts/stage-workspace-packages.cjs
