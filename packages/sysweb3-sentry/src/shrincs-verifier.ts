import { hmac } from '@noble/hashes/hmac.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { base64 } from '@scure/base';
import { concat, equal, fail, hash256, hashBytes, nonzero } from './bytes.js';
import { SHRINCS_WORKER_BASE64 } from './shrincs-worker-bytes.js';

type Worker = {
  memory: WebAssembly.Memory;
  seed_address(): number;
  public_address(): number;
  digest_address(): number;
  signature_address(): number;
  run_payment(op: number, domain: number): number;
  verify_payment(domain: number): number;
  verify_owner(length: number): number;
};

const contexts = { payment: 0, owner: 2, voting: 3, collateral: 4, operator: 5 } as const;
type Role = keyof typeof contexts;
let modulePromise: Promise<WebAssembly.Module> | undefined;

// Only compiled code is shared. A fresh instance isolates each role and key.
async function worker(): Promise<Worker> {
  modulePromise ??= WebAssembly.compile(Uint8Array.from(base64.decode(SHRINCS_WORKER_BASE64)));
  const instance = await WebAssembly.instantiate(await modulePromise);
  return instance.exports as unknown as Worker;
}

export function operatorSeed(credential: Uint8Array, genesisHash: string): Uint8Array {
  const genesis = hashBytes(genesisHash, 'operator network');
  if (credential.length !== 48 || !nonzero(credential) || !nonzero(genesis))
    fail('INVALID_KEY', 'Invalid SHRINCS operator credential');
  const input = concat(new TextEncoder().encode('SYS_SENTRY_SHRINCS_OPERATOR_SEED_V1'), genesis, Uint8Array.of(0));
  const seed = new Uint8Array(48);
  const first = hmac(sha256, credential, input);
  input[input.length - 1] = 1;
  const last = hmac(sha256, credential, input);
  seed.set(first);
  seed.set(last.subarray(0, 16), 32);
  first.fill(0);
  last.fill(0);
  return seed;
}

// The transcript and purpose are hashed again by Core before operator signing.
export function operatorDigest(hash: Uint8Array, purpose: 0 | 1 | 2 | 3 | 11 | 13) {
  if (hash.length !== 32 || !nonzero(hash)) fail('INVALID_HASH', 'Invalid operator authorization');
  return hash256(concat(new TextEncoder().encode('SYS_SENTRY_SHRINCS_OPERATOR_AUTH_V2'), hash, Uint8Array.of(purpose)));
}

export async function shrincsKeyOrSignature(
  role: Role, seed: Uint8Array, digest?: Uint8Array, expected?: Uint8Array
): Promise<Uint8Array> {
  if (!Object.prototype.hasOwnProperty.call(contexts, role) || seed.length !== 48 ||
      (digest && (role === 'owner' || digest.length !== 32 || expected?.length !== 48)))
    fail('INVALID_KEY', 'Invalid SHRINCS signing input');
  const wasm = await worker();
  try {
    const input = new Uint8Array(wasm.memory.buffer);
    input.set(seed, wasm.seed_address());
    if (digest) input.set(digest, wasm.digest_address());
    // These roles never reserve or consume a compact owner or payment slot.
    if (wasm.run_payment(digest ? 1 : 0, contexts[role]) !== 1)
      fail('SIGNATURE_FAILED', 'SHRINCS operation failed');
    const bytes = new Uint8Array(wasm.memory.buffer);
    const key = bytes.slice(wasm.public_address(), wasm.public_address() + 48);
    if (!digest) return key;
    if (!equal(key, expected!) || bytes[wasm.signature_address()] !== 0xff)
      fail('WRONG_KEY', 'SHRINCS key does not match its recorded public key');
    return bytes.slice(wasm.signature_address(), wasm.signature_address() + 5777);
  } finally {
    new Uint8Array(wasm.memory.buffer).fill(0);
  }
}

export async function verifyShrincs(
  role: Role, publicKey: Uint8Array, digest: Uint8Array, signature: Uint8Array
): Promise<boolean> {
  if (publicKey.length !== 48 || !nonzero(publicKey) || digest.length !== 32 ||
      (role === 'owner' ? signature.length < 548 || signature.length > 5777 :
        !Object.prototype.hasOwnProperty.call(contexts, role) || signature.length !== 5777 || signature[0] !== 0xff)) return false;
  const verifier = await worker();
  const memory = new Uint8Array(verifier.memory.buffer);
  memory.set(publicKey, verifier.public_address());
  memory.set(digest, verifier.digest_address());
  memory.set(signature, verifier.signature_address());
  return role === 'owner' ? verifier.verify_owner(signature.length) === 1 :
    verifier.verify_payment(contexts[role]) === 1;
}

export function verifyShrincsOwner(publicKey: Uint8Array, digest: Uint8Array, signature: Uint8Array) {
  return verifyShrincs('owner', publicKey, digest, signature);
}
