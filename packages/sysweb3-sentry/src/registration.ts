import { managementPayload } from './management-codec.js';

export {
  getSentryBoundRegistrationColdKeyCommitment,
  getSentryRegistrationColdKeyCommitment,
} from './management-codec.js';

/** The external bootstrap owner is disclosed only by a bound registration. */
export function getSentryBootstrapOwnerOpening(transactionHex: string) {
  const { payload } = managementPayload(transactionHex, 'register');
  if (payload.kind !== 'register' || !payload.boundCollateral) return undefined;
  return {
    leafVersion: payload.ownerLeafVersion!,
    publicKey: Uint8Array.from(payload.boundCollateral.opening),
  };
}
