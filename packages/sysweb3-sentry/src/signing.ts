import { fail, fromHex, hex, nonzero } from './bytes.js';
import {
  decodeSentryTransaction,
  encodeTransaction,
  locateServicePayload,
  opReturn,
  payloadBytes,
} from './codec.js';
import {
  reviewSentryOperation,
  validateSentryOperationRequest,
} from './review.js';

import type {
  SentryImportedKey,
  SentryOperationResponse,
  SentryReviewContext,
  SentryScheme,
} from './types.js';

const BLS_BASIC_DST = 'BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_NUL_';

function assertScheme(scheme: SentryScheme): void {
  if (scheme !== 'bls-basic' && scheme !== 'shrincs-sha256')
    fail('UNSUPPORTED_SCHEME', 'Unsupported Sentry operator scheme');
}

/** Core binds the operator credential to the selected network. */
export async function importSentryOperatorKey(
  scheme: SentryScheme,
  secretKeyHex: string,
  genesisHash?: string
): Promise<SentryImportedKey> {
  assertScheme(scheme);
  const secret = fromHex(
    secretKeyHex,
    'operator secret key',
    scheme === 'bls-basic' ? 32 : 48
  );
  let publicKey: Uint8Array;
  try {
    if (scheme === 'bls-basic') {
      const { deriveSentryClassicalPublicKey } = await import(
        './classical-public-key.js'
      );
      publicKey = await deriveSentryClassicalPublicKey(scheme, secret);
    } else {
      const { operatorSeed, shrincsKeyOrSignature } = await import('./shrincs-verifier.js');
      const seed = operatorSeed(secret, genesisHash!);
      try {
        publicKey = await shrincsKeyOrSignature('operator', seed);
      } finally {
        seed.fill(0);
      }
    }
    return { scheme, publicKey: hex(publicKey), secretKey: hex(secret) };
  } catch {
    // Never pass third-party exception details (which may contain key material)
    // across the caller's dapp boundary.
    return fail('INVALID_SECRET_KEY', 'Invalid Sentry operator secret key');
  } finally {
    secret.fill(0);
  }
}

export async function deriveSentryOperatorKey(
  scheme: SentryScheme,
  seedHex: string,
  genesisHash?: string
): Promise<SentryImportedKey> {
  assertScheme(scheme);
  const seed = fromHex(
    seedHex,
    'key generation seed',
    scheme === 'bls-basic' ? 32 : 48
  );
  let secret: Uint8Array | undefined;
  try {
    if (scheme === 'bls-basic') {
      const { bls12_381 } = await import('@noble/curves/bls12-381.js');
      const { bytesToNumberBE } = await import('@noble/curves/utils.js');
      const { hkdf } = await import('@noble/hashes/hkdf.js');
      const { sha256 } = await import('@noble/hashes/sha2.js');
      // Match Core's BasicSchemeMPL::KeyGen / HDKeys::KeyGen exactly.
      // Noble keygen consumes 48 bytes of direct entropy; it is not this
      // 32-byte IKM -> HKDF-SHA256 -> Fr derivation.
      const ikm = new Uint8Array(seed.length + 1);
      ikm.set(seed);
      let okm: Uint8Array | undefined;
      try {
        okm = hkdf(
          sha256,
          ikm,
          new TextEncoder().encode('BLS-SIG-KEYGEN-SALT-'),
          Uint8Array.of(0, 48),
          48
        );
        const field = bls12_381.fields.Fr;
        secret = field.toBytes(field.create(bytesToNumberBE(okm)));
      } finally {
        ikm.fill(0);
        okm?.fill(0);
      }
    } else {
      secret = seed;
    }
    return await importSentryOperatorKey(scheme, hex(secret), genesisHash);
  } finally {
    seed.fill(0);
    secret?.fill(0);
  }
}

export async function signSentryOperation(
  value: unknown,
  context: SentryReviewContext,
  importedKey: SentryImportedKey
): Promise<SentryOperationResponse> {
  // Do not let account/RPC cache mutation during lazy crypto loading alter the
  // reviewed context. The caller still rechecks liveness before broadcasting.
  context = {
    ...context,
    chain: { ...context.chain },
    previousTransactions: [...context.previousTransactions],
    node: {
      ...context.node,
      pqOwnerRecord: context.node.pqOwnerRecord
        ? { ...context.node.pqOwnerRecord }
        : undefined,
      pqRecord: context.node.pqRecord
        ? { ...context.node.pqRecord }
        : undefined,
      collateralOutpoint: context.node.collateralOutpoint
        ? { ...context.node.collateralOutpoint }
        : undefined,
    },
  };
  importedKey = { ...importedKey };
  const request = validateSentryOperationRequest(value);
  const review = reviewSentryOperation(request, context);
  if (review.scheme !== importedKey.scheme)
    fail('KEY_MISMATCH', 'Selected operator key uses another scheme');
  const tx = decodeSentryTransaction(request.transactionHex);
  if (
    tx.inputs.some(
      (input) => input.scriptHex !== '' || input.witness.length !== 0
    )
  ) {
    fail(
      'SIGNED_FUNDING',
      'Fee inputs must be signed after operator authorization'
    );
  }
  const { payload, outputIndex } = locateServicePayload(tx);
  if (nonzero(payload.signature))
    fail(
      'ALREADY_AUTHORIZED',
      'Service transaction already contains an operator signature'
    );
  const key = await importSentryOperatorKey(
    importedKey.scheme,
    importedKey.secretKey,
    context.chain.genesisHash
  );
  if (
    key.publicKey !== context.node.operatorPublicKey.toLowerCase() ||
    key.publicKey !== importedKey.publicKey.toLowerCase()
  ) {
    fail('KEY_MISMATCH', 'Selected key does not match the registered operator');
  }
  const secret = fromHex(key.secretKey, 'operator secret key');
  const digest = fromHex(review.authorizationHash, 'authorization digest', 32);
  try {
    if (review.scheme === 'bls-basic') {
      const { bls12_381 } = await import('@noble/curves/bls12-381.js');
      const basic = bls12_381.longSignatures;
      payload.signature = basic
        .sign(basic.hash(digest, BLS_BASIC_DST), secret)
        .toBytes();
    } else {
      const { operatorSeed, operatorDigest, shrincsKeyOrSignature } = await import('./shrincs-verifier.js');
      const seed = operatorSeed(secret, context.chain.genesisHash);
      try {
        payload.signature = await shrincsKeyOrSignature('operator', seed, operatorDigest(digest, 2), fromHex(key.publicKey));
      } finally {
        seed.fill(0);
      }
    }
    tx.outputs[outputIndex].scriptHex = hex(opReturn(payloadBytes(payload)));
    const transactionHex = hex(encodeTransaction(tx));
    const result = { ...request, transactionHex };
    if (!(await verifySentryOperation(result, context)))
      fail('SIGNATURE_FAILED', 'Operator authorization did not verify');
    return {
      version: 1,
      operation: 'updateService',
      transactionHex,
      operatorPublicKey: key.publicKey,
      authorizationHash: review.authorizationHash,
    };
  } finally {
    secret.fill(0);
    digest.fill(0);
  }
}

/** Works both before and after the distinct fee-input signing step. */
export async function verifySentryOperation(
  value: unknown,
  context: SentryReviewContext
): Promise<boolean> {
  try {
    const request = validateSentryOperationRequest(value);
    const review = reviewSentryOperation(request, context);
    const { payload } = locateServicePayload(
      decodeSentryTransaction(request.transactionHex)
    );
    if (!nonzero(payload.signature)) return false;
    const digest = fromHex(review.authorizationHash, 'authorization hash', 32);
    const publicKey = fromHex(
      context.node.operatorPublicKey,
      'operator public key',
      48
    );
    if (review.scheme === 'bls-basic') {
      const { bls12_381 } = await import('@noble/curves/bls12-381.js');
      const basic = bls12_381.longSignatures;
      return basic.verify(
        payload.signature,
        basic.hash(digest, BLS_BASIC_DST),
        publicKey
      );
    }
    const { operatorDigest, verifyShrincs } = await import('./shrincs-verifier.js');
    return await verifyShrincs('operator', publicKey, operatorDigest(digest, 2), payload.signature);
  } catch {
    return false;
  }
}
