import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';

import { getSentryBoundRegistrationColdKeyCommitment } from '@sidhujag/sysweb3-sentry/registration';
import {
  decodeSentryTransaction,
  encodeTransaction,
  extractOpReturn,
  opReturn,
} from '../dist/codec.js';
import {
  managementPayload,
  managementPayloadBytes,
} from '../dist/management-codec.js';

const core = JSON.parse(
  readFileSync(
    new URL('./fixtures/bound-registration-core.json', import.meta.url)
  )
);

test('fee signing and management use the same canonical Core registration bytes', () => {
  const { payload, outputIndex } = managementPayload(
    core.signedHex,
    'register'
  );
  const displayed = Buffer.from(payload.boundCollateral.coldKeyCommitment)
    .reverse()
    .toString('hex');
  assert.equal(
    getSentryBoundRegistrationColdKeyCommitment(core.signedHex),
    displayed
  );
  const original = decodeSentryTransaction(core.signedHex);
  const badSignature = {
    ...payload,
    primarySignature: payload.primarySignature.subarray(1),
  };
  const withPayload = (tx, bytes) => {
    tx.outputs[outputIndex].scriptHex = Buffer.from(opReturn(bytes)).toString(
      'hex'
    );
  };
  const mutations = [
    [(tx) => tx.inputs[0].vout++, 'INPUTS_MISMATCH'],
    [
      (tx) => tx.outputs.push({ ...tx.outputs[outputIndex] }),
      'INVALID_PAYLOAD',
    ],
    [
      (tx) => {
        tx.outputs[outputIndex].valueSatoshis = '1';
      },
      'INVALID_PAYLOAD',
    ],
    [
      (tx) => withPayload(tx, managementPayloadBytes(badSignature)),
      'INVALID_PAYLOAD',
    ],
    [
      (tx) => {
        const bytes = extractOpReturn(
          Buffer.from(tx.outputs[outputIndex].scriptHex, 'hex')
        );
        withPayload(tx, Buffer.concat([bytes, Buffer.of(0)]));
      },
      'TRAILING_DATA',
    ],
  ];
  for (const [mutate, code] of mutations) {
    const tx = structuredClone(original);
    mutate(tx);
    const encoded = Buffer.from(encodeTransaction(tx)).toString('hex');
    assert.throws(() => managementPayload(encoded, 'register'), { code });
    assert.throws(() => getSentryBoundRegistrationColdKeyCommitment(encoded), {
      code,
    });
  }
});
