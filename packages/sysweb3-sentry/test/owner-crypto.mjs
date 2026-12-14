import assert from 'node:assert/strict';
import { signSentryManagementOperation } from '../dist/index.js';
import { SENTRY_SHRINCS_OWNER_CONTEXT } from '../dist/p2mr.js';
import { SHRINCS_WORKER_BASE64 } from '../dist/shrincs-worker-bytes.js';
import { shrincsKeyOrSignature, verifyShrincsOwner } from '../dist/shrincs-verifier.js';

import { GENESIS } from './fixture.mjs';
export const shrincsOwnerReleaseProfile = { genesisHash: GENESIS, hrp: 'tsys', shrincsOwnerActive: true };

// The wallet owns compact reservations. These synthetic fixtures sign statelessly.
const crypto = {
  derivePublicKey: (seed) => shrincsKeyOrSignature('owner', seed),
  async sign(seed, digest, context) {
    assert.equal(context, SENTRY_SHRINCS_OWNER_CONTEXT);
    const { instance } = await WebAssembly.instantiate(Buffer.from(SHRINCS_WORKER_BASE64, 'base64'));
    const w = instance.exports;
    const memory = new Uint8Array(w.memory.buffer);
    memory.set(seed, w.seed_address());
    memory.set(digest, w.digest_address());
    assert.equal(w.run_payment(1, 2), 1);
    return new Uint8Array(w.memory.buffer).slice(w.signature_address(), w.signature_address() + 5777);
  },
  verify(pub, digest, context, signature) {
    assert.equal(context, SENTRY_SHRINCS_OWNER_CONTEXT);
    return verifyShrincsOwner(pub, digest, signature);
  },
};

export const signWithOwner = (request, context, key, id) =>
  signSentryManagementOperation(request, context, key, id, crypto);
