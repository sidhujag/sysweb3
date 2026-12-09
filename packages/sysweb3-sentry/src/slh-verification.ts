import { isBytes } from '@noble/hashes/utils.js';

const SHAKE_128S_PUBLIC_KEY_BYTES = 32;
const SHAKE_128S_SIGNATURE_BYTES = 7856;

/** Preserve false for malformed wire encodings now that Noble throws on length. */
export async function verifySentrySlhSignature(
  signature: Uint8Array,
  digest: Uint8Array,
  publicKey: Uint8Array,
  context: Uint8Array
): Promise<boolean> {
  if (
    !isBytes(signature) ||
    signature.length !== SHAKE_128S_SIGNATURE_BYTES ||
    !isBytes(publicKey) ||
    publicKey.length !== SHAKE_128S_PUBLIC_KEY_BYTES
  )
    return false;
  const { slh_dsa_shake_128s } = await import('@noble/post-quantum/slh-dsa.js');
  return slh_dsa_shake_128s.verify(signature, digest, publicKey, { context });
}
