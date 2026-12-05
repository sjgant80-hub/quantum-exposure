import { bls12_381 as bls } from '@noble/curves/bls12-381';

export function signVote(privateKey: Uint8Array, proposal: Uint8Array): Uint8Array {
  return bls.sign(proposal, privateKey);
}

export function tally(sigs: Uint8Array[], pubs: Uint8Array[], proposal: Uint8Array): boolean {
  const aggSig = bls.aggregateSignatures(sigs);
  const aggPub = bls.aggregatePublicKeys(pubs);
  return bls.verify(aggSig, proposal, aggPub);
}
