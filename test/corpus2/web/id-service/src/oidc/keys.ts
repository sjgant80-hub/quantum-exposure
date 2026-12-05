import {
  SignJWT,
  createRemoteJWKSet,
  exportJWK,
  generateKeyPair,
  jwtVerify,
  type JWK,
  type JWTPayload,
  type KeyLike,
} from 'jose';

import { env } from '../env';

/**
 * Signing keys for the ID tokens we issue, plus verification of assertions that
 * federated partners send us during account linking.
 */

const ID_TOKEN_ALG = 'ES256';
const PARTNER_ASSERTION_ALGS = ['EdDSA'];

const ISSUER = env.OIDC_ISSUER;
const PARTNER_ISSUER = env.PARTNER_ISSUER;

interface ActiveKey {
  kid: string;
  privateKey: KeyLike;
  publicJwk: JWK;
  createdAt: number;
}

let active: ActiveKey | null = null;
const retired: JWK[] = [];

export async function rotateSigningKey(kid: string): Promise<ActiveKey> {
  const { privateKey, publicKey } = await generateKeyPair(ID_TOKEN_ALG, { extractable: true });
  const publicJwk: JWK = { ...(await exportJWK(publicKey)), kid, alg: ID_TOKEN_ALG, use: 'sig' };

  if (active) retired.unshift(active.publicJwk);
  retired.splice(2); // keep the two previous keys published for in-flight tokens

  active = { kid, privateKey, publicJwk, createdAt: Date.now() };
  return active;
}

/** Served at /.well-known/jwks.json */
export function jwks(): { keys: JWK[] } {
  return { keys: active ? [active.publicJwk, ...retired] : [...retired] };
}

export async function mintIdToken(subject: string, clientId: string, nonce?: string): Promise<string> {
  if (!active) throw new Error('no active signing key; call rotateSigningKey() at boot');

  return new SignJWT(nonce ? { nonce } : {})
    .setProtectedHeader({ alg: ID_TOKEN_ALG, kid: active.kid, typ: 'JWT' })
    .setSubject(subject)
    .setIssuer(ISSUER)
    .setAudience(clientId)
    .setIssuedAt()
    .setExpirationTime('10m')
    .sign(active.privateKey);
}

const partnerKeys = createRemoteJWKSet(new URL(env.PARTNER_JWKS_URL), {
  cooldownDuration: 30_000,
  cacheMaxAge: 10 * 60_000,
});

export async function verifyPartnerAssertion(assertion: string): Promise<JWTPayload> {
  const { payload } = await jwtVerify(assertion, partnerKeys, {
    algorithms: PARTNER_ASSERTION_ALGS,
    issuer: PARTNER_ISSUER,
    audience: ISSUER,
    maxTokenAge: '5m',
  });
  return payload;
}
