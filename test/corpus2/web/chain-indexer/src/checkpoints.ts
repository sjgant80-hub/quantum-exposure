import { JsonRpcProvider, Wallet, verifyMessage } from 'ethers';

import { log } from './log';

/**
 * Every CHECKPOINT_INTERVAL blocks the indexer publishes a checkpoint that
 * downstream consumers can use to skip re-indexing. Consumers only accept a
 * checkpoint signed by one of the indexer addresses in their allow-list.
 */

export const CHECKPOINT_INTERVAL = 5_000;

export interface Checkpoint {
  chainId: number;
  height: number;
  stateRoot: string;
  indexedAt: string;
}

export interface SignedCheckpoint {
  checkpoint: Checkpoint;
  signature: string;
  signer: string;
}

const SIGNER_ENV = 'INDEXER_SIGNER_KEY';

function loadSigner(provider?: JsonRpcProvider): Wallet {
  const key = process.env[SIGNER_ENV];
  if (!key) throw new Error(`${SIGNER_ENV} is not set; refusing to publish unsigned checkpoints`);
  return new Wallet(key, provider);
}

/** Stable byte-for-byte encoding; field order matters. */
export function canonical(cp: Checkpoint): string {
  return JSON.stringify([cp.chainId, cp.height, cp.stateRoot.toLowerCase(), cp.indexedAt]);
}

export async function signCheckpoint(cp: Checkpoint, signer: Wallet = loadSigner()): Promise<SignedCheckpoint> {
  if (cp.height % CHECKPOINT_INTERVAL !== 0) {
    throw new RangeError(`height ${cp.height} is not on a checkpoint boundary`);
  }
  const signature = await signer.signMessage(canonical(cp));
  return { checkpoint: cp, signature, signer: signer.address };
}

export function recoverCheckpointSigner(signed: SignedCheckpoint): string {
  return verifyMessage(canonical(signed.checkpoint), signed.signature);
}

export function isTrustedCheckpoint(signed: SignedCheckpoint, allowList: ReadonlySet<string>): boolean {
  try {
    const recovered = recoverCheckpointSigner(signed).toLowerCase();
    if (recovered !== signed.signer.toLowerCase()) {
      log.warn({ claimed: signed.signer, recovered }, 'checkpoint signer mismatch');
      return false;
    }
    return allowList.has(recovered);
  } catch (err) {
    log.warn({ err }, 'checkpoint signature could not be verified');
    return false;
  }
}
