'use strict';

const { createHmac, timingSafeEqual } = require('node:crypto');

const TOLERANCE_SECONDS = 300;

/**
 * Each upstream signs its webhook bodies a little differently. Keep this table
 * small and boring; anything clever belongs in the provider adapters.
 */
const SCHEMES = {
  stripe: { header: 'stripe-signature', digest: 'sha256' },
  github: { header: 'x-hub-signature-256', digest: 'sha256', prefix: 'sha256=' },
  // a few self-hosted Gogs instances still only send the old header
  gogs: { header: 'x-hub-signature', digest: 'sha1', prefix: 'sha1=' },
};

function mac(secret, digest, payload) {
  return createHmac(digest, secret).update(payload).digest('hex');
}

function safeEqualHex(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const left = Buffer.from(a, 'hex');
  const right = Buffer.from(b, 'hex');
  return left.length > 0 && left.length === right.length && timingSafeEqual(left, right);
}

function parseStripeHeader(value) {
  const parts = Object.create(null);
  for (const item of String(value || '').split(',')) {
    const [k, v] = item.split('=');
    if (k && v) (parts[k.trim()] ||= []).push(v.trim());
  }
  return { timestamp: Number(parts.t?.[0]), signatures: parts.v1 || [] };
}

function verifyStripe(rawBody, headerValue, secret, now = Date.now()) {
  const { timestamp, signatures } = parseStripeHeader(headerValue);
  if (!Number.isFinite(timestamp)) return false;
  if (Math.abs(now / 1000 - timestamp) > TOLERANCE_SECONDS) return false;
  const expected = mac(secret, SCHEMES.stripe.digest, `${timestamp}.${rawBody}`);
  return signatures.some((sig) => safeEqualHex(sig, expected));
}

function verifyPrefixed(scheme, rawBody, headerValue, secret) {
  if (!headerValue || !headerValue.startsWith(scheme.prefix)) return false;
  const received = headerValue.slice(scheme.prefix.length);
  return safeEqualHex(received, mac(secret, scheme.digest, rawBody));
}

/**
 * @param {'stripe'|'github'|'gogs'} source
 * @param {{ headers: Record<string, string>, rawBody: string | Buffer }} req
 * @param {string} secret
 */
function verifyWebhook(source, req, secret) {
  const scheme = SCHEMES[source];
  if (!scheme) throw new Error(`unknown webhook source: ${source}`);
  if (!secret) throw new Error(`no signing secret configured for ${source}`);
  const header = req.headers[scheme.header];
  if (source === 'stripe') return verifyStripe(req.rawBody, header, secret);
  return verifyPrefixed(scheme, req.rawBody, header, secret);
}

module.exports = { verifyWebhook, SCHEMES };
