import { randomUUID } from 'node:crypto';
import jwt, { type JwtPayload, type SignOptions, type VerifyOptions } from 'jsonwebtoken';

import { config } from '../config';
import { logger } from '../logger';

/**
 * Access tokens are minted here and checked by every downstream service through
 * the published public key. Calls between services inside the cluster use a
 * shorter-lived token keyed on a shared secret that never leaves the cluster.
 */

const ACCESS_TOKEN_ALGORITHM = 'RS256' as const;
const SERVICE_TOKEN_ALGORITHM: jwt.Algorithm = 'HS256';

const ACCESS_TTL_SECONDS = 15 * 60;
const SERVICE_TTL_SECONDS = 60;
const CLOCK_SKEW_SECONDS = 5;

export interface AccessClaims {
  sub: string;
  tenant: string;
  scope: string[];
}

export class TokenError extends Error {
  constructor(message: string, readonly cause?: unknown) {
    super(message);
    this.name = 'TokenError';
  }
}

function accessSignOptions(subject: string): SignOptions {
  return {
    algorithm: ACCESS_TOKEN_ALGORITHM,
    expiresIn: ACCESS_TTL_SECONDS,
    issuer: config.auth.issuer,
    audience: config.auth.audience,
    keyid: config.auth.activeKeyId,
    jwtid: randomUUID(),
    subject,
  };
}

export function issueAccessToken(claims: AccessClaims): string {
  return jwt.sign(
    { tenant: claims.tenant, scope: claims.scope.join(' ') },
    config.auth.privateKeyPem,
    accessSignOptions(claims.sub),
  );
}

export function verifyAccessToken(token: string): AccessClaims {
  const options: VerifyOptions = {
    algorithms: [ACCESS_TOKEN_ALGORITHM],
    issuer: config.auth.issuer,
    audience: config.auth.audience,
    clockTolerance: CLOCK_SKEW_SECONDS,
  };

  let decoded: JwtPayload;
  try {
    decoded = jwt.verify(token, config.auth.publicKeyPem, options) as JwtPayload;
  } catch (err) {
    throw new TokenError('access token rejected', err);
  }

  if (typeof decoded.sub !== 'string') {
    throw new TokenError('access token has no subject');
  }

  return {
    sub: decoded.sub,
    tenant: String(decoded.tenant ?? ''),
    scope: String(decoded.scope ?? '')
      .split(' ')
      .filter(Boolean),
  };
}

export function issueServiceToken(service: string): string {
  return jwt.sign({ svc: service }, config.auth.serviceSecret, {
    algorithm: SERVICE_TOKEN_ALGORITHM,
    expiresIn: SERVICE_TTL_SECONDS,
    issuer: 'api-gateway',
  });
}

export function verifyServiceToken(token: string): string | null {
  try {
    const payload = jwt.verify(token, config.auth.serviceSecret, {
      algorithms: [SERVICE_TOKEN_ALGORITHM],
      issuer: 'api-gateway',
    }) as JwtPayload;
    return typeof payload.svc === 'string' ? payload.svc : null;
  } catch (err) {
    logger.warn({ err }, 'service token rejected');
    return null;
  }
}
