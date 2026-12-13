import { base64 } from '@scure/base';
import { SHRINCS_WORKER_BASE64 } from './shrincs-worker-bytes.js';

type PublicVerifier = {
  memory: WebAssembly.Memory;
  public_address(): number;
  digest_address(): number;
  signature_address(): number;
  verify_owner(length: number): number;
};

let modulePromise: Promise<WebAssembly.Module> | undefined;

/** The worker fixes the owner context internally. Each review gets independent memory. */
export async function verifyShrincsOwner(publicKey: Uint8Array, digest: Uint8Array, signature: Uint8Array): Promise<boolean> {
  if (publicKey.length !== 48 || digest.length !== 32 || signature.length < 548 || signature.length > 5777)
    return false;
  modulePromise ??= WebAssembly.compile(Uint8Array.from(base64.decode(SHRINCS_WORKER_BASE64)));
  const instance = await WebAssembly.instantiate(await modulePromise);
  const verifier = instance.exports as unknown as PublicVerifier;
  const memory = new Uint8Array(verifier.memory.buffer);
  memory.set(publicKey, verifier.public_address());
  memory.set(digest, verifier.digest_address());
  memory.set(signature, verifier.signature_address());
  return verifier.verify_owner(signature.length) === 1;
}
