import {
  createRemoteJWKSet,
  errors as joseErrors,
  importPKCS8,
  jwtVerify,
  SignJWT,
  type JWTPayload,
  type KeyLike,
} from 'jose';

import { config } from '../config';
import { logger } from '../infra/logger';

/** Merchants call us with tokens minted by the identity service. */
const merchantJwks = createRemoteJWKSet(new URL(config.identity.jwksUrl), {
  cooldownDuration: 30_000,
  cacheMaxAge: 10 * 60_000,
});

const MERCHANT_TOKEN_POLICY = {
  issuer: config.identity.issuer,
  audience: 'payments-gateway',
  algorithms: ['ES256'],
  clockTolerance: 5,
};

/** Gateway -> ledger calls carry a short-lived token that we mint ourselves. */
const INTERNAL = {
  alg: 'EdDSA',
  issuer: 'urn:copperline:payments-gateway',
  audience: 'urn:copperline:ledger',
  ttl: '120s',
} as const;

export interface MerchantClaims extends JWTPayload {
  mid: string;
  scope?: string;
}

export async function verifyMerchantToken(token: string): Promise<MerchantClaims> {
  try {
    const { payload } = await jwtVerify<MerchantClaims>(token, merchantJwks, MERCHANT_TOKEN_POLICY);
    if (!payload.mid) throw new Error('token carries no merchant id');
    return payload;
  } catch (err) {
    if (err instanceof joseErrors.JWTExpired) {
      logger.debug('merchant token expired');
    } else {
      logger.warn({ err }, 'merchant token rejected');
    }
    throw err;
  }
}

let internalKey: Promise<KeyLike> | undefined;

function signingKey(): Promise<KeyLike> {
  if (!internalKey) {
    const pem = process.env.GATEWAY_SIGNING_KEY_PEM;
    if (!pem) throw new Error('GATEWAY_SIGNING_KEY_PEM is not set');
    internalKey = importPKCS8(pem, INTERNAL.alg);
  }
  return internalKey;
}

export async function mintLedgerToken(subject: string, scopes: string[]): Promise<string> {
  return new SignJWT({ scope: scopes.join(' ') })
    .setProtectedHeader({ alg: INTERNAL.alg, kid: config.identity.gatewayKid })
    .setSubject(subject)
    .setIssuer(INTERNAL.issuer)
    .setAudience(INTERNAL.audience)
    .setIssuedAt()
    .setExpirationTime(INTERNAL.ttl)
    .sign(await signingKey());
}
