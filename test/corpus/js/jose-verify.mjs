import * as jose from 'jose';

const ISSUER = 'https://login.example.com/';
const JWKS = jose.createRemoteJWKSet(new URL(`${ISSUER}.well-known/jwks.json`));

export async function verifyAccessToken(token) {
  const { payload } = await jose.jwtVerify(token, JWKS, {
    issuer: ISSUER,
    audience: 'api://orders',
    algorithms: ['ES256', 'EdDSA'],
  });
  return payload;
}
