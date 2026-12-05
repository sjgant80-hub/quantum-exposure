import jwt, { SignOptions } from 'jsonwebtoken';
import { readFileSync } from 'node:fs';

const signingKey = readFileSync('/run/secrets/jwt_signing_key');

export function issueServiceToken(service: string, keyid: string): string {
  const opts: SignOptions = { algorithm: 'PS384', expiresIn: '10m', keyid };
  return jwt.sign({ sub: service, scope: 'internal' }, signingKey, opts);
}
