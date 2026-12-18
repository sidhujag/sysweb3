# Publishing the SysWeb3 SDK to npm

Use a clean checkout of the reviewed release with Node.js 26.12.1 and Yarn 1.22.22.
The root package is private. Publish individual packages under `@sidhujag`.

> **`yarn build:all` publishes packages.** It calls `publishCode`, which runs
> `release:npm`. The root `publish:all` also publishes. Both include Core and
> skip Sentry. Avoid these commands when preparing or checking archives.

## Release order

First verify `coinselectsyscoin@1.2.2`, then `syscointx-js@2.1.1`, then
`syscoinjs-lib@2.1.1`. Keep `@sidhujag/sysweb3-core@1.0.30` unchanged.
Sentry can ship independently. Release Keyring last.

| Package | Version | Prerequisites |
| --- | --- | --- |
| `@sidhujag/sysweb3-network` | 2.0.3 | Independent |
| `@sidhujag/sysweb3-utils` | 1.1.285 | Network and syscoinjs-lib |
| `@sidhujag/sysweb3-sentry` | 0.1.6 | Independent |
| `@sidhujag/sysweb3-keyring` | 2.1.28 | Core, Network, Utils, Sentry and syscoinjs-lib |

## Prepare one archive

Reuse the reviewed archive when available. For a fresh build, run
`yarn install --frozen-lockfile --ignore-scripts` at the repository root. Once the
prerequisites are published, change into the selected directory under `packages/`.

- **Network, Utils and Keyring** use Yarn. Repeat the frozen install there,
  run `npm run build` and `npm run copy`, then `npm pack ./dist --ignore-scripts --json`.
- **Sentry** uses npm. Run `npm ci --ignore-scripts --workspaces=false` and
  `npm test` (includes the build). Run `npm pack . --ignore-scripts --json`
  from the package root so the archive includes its manifest and `dist/`.

The CI helper `scripts/prepare-keyring-source-ci.sh` is for disposable checkouts.
It rewrites the Utils and Keyring locks with local tarballs. A passing source test
does not establish that the public registry can supply those packages.

## Verify each release

1. Check the archive name, version, files and SHA-512 integrity against the
   reviewed release and dependent lockfiles. Keep the exact approved `.tgz`.
2. Set `spec` to the full package name and version, such as `@sidhujag/sysweb3-network@2.0.3`.
   Check `npm view "$spec" dist --json --registry=https://registry.npmjs.org/`.
   If published, skip to verification. For an approved, unpublished release,
   a maintainer can set `archive` to the reviewed tarball’s absolute path and run
   `npm publish "$archive" --access public --registry=https://registry.npmjs.org/`.
3. Read the registry metadata again. Download `dist.tarball` and compare its
   SHA-512 with `dist.integrity`, the reviewed archive and the lockfile integrity
   entries before releasing dependents. Stop on a mismatch. If the published
   bytes differ, review a new version and update dependent pins and locks.
4. Pin exact versions in consumers. Update Pali's extension and mobile code,
   both manifests, `yarn.lock` and `apps/mobile/package-lock.json` together.
   Check both Sysnode backend and dashboard locks for Sentry. Verify clean
   installs with empty caches and no staged packages.
