# SysWeb3 v1 staging builds

These temporary packages are for matching pre-activation Core and wallet tests.
Use the official npm releases once reviewed and published.

## Sentry
Source revision `e1d2b38a56a03654438408ec40c4e00c2152adc9` in sidhujag/sysweb3.
From packages/sysweb3-sentry run `npm ci --ignore-scripts`, `npm test`
and `npm pack --ignore-scripts`.

## Keyring
Source revision `1efeed962d5e296b8950093a622da674c67ec1ca` in sidhujag/sysweb3.
In a disposable checkout with Node 26 and Yarn 1.22.22 run:

```sh
bash scripts/prepare-keyring-source-ci.sh "$(mktemp -d)"
node node_modules/typescript/bin/tsc -p packages/sysweb3-keyring/tsconfig.json
node node_modules/typescript/bin/tsc -p packages/sysweb3-keyring/tsconfig-ledger-host.json
cd packages/sysweb3-keyring
node ../../scripts/package/copy.js
npm pack ./dist --ignore-scripts
```

Install both pinned tarballs together. The Keyring requires the exact Sentry
version listed above. Compare package integrity against the consumer lockfiles.
