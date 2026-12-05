import https from 'node:https';
import tls from 'node:tls';
import { once } from 'node:events';

import { logger } from './logger.mjs';

// ---------------------------------------------------------------------------
// Settlement upstream
//
// The settlement vendor's front-end only negotiates TLS 1.2. Pin both ends so a
// Node or OpenSSL upgrade can't silently change what we offer them.
// ---------------------------------------------------------------------------

const SETTLEMENT_TLS = Object.freeze({
  minVersion: 'TLSv1.2',
  maxVersion: 'TLSv1.2',
  rejectUnauthorized: true,
});

export async function openSettlementSocket({
  host = process.env.SETTLEMENT_HOST,
  port = Number(process.env.SETTLEMENT_PORT ?? 7443),
  timeoutMs = 10_000,
} = {}) {
  if (!host) throw new Error('SETTLEMENT_HOST is not set');

  const socket = tls.connect({ host, port, servername: host, ...SETTLEMENT_TLS });
  socket.setTimeout(timeoutMs, () => socket.destroy(new Error('settlement connect timed out')));

  await once(socket, 'secureConnect');
  socket.setTimeout(0);
  if (!socket.authorized) {
    socket.destroy();
    throw new Error(`settlement certificate not trusted: ${socket.authorizationError}`);
  }
  logger.info({ host, protocol: socket.getProtocol() }, 'settlement link up');
  return socket;
}

// ---------------------------------------------------------------------------
// Service mesh
//
// Every hop inside the mesh runs OpenSSL 3.5 or later, so we can require the
// hybrid group and refuse anything that can't speak it.
// ---------------------------------------------------------------------------

const MESH_KEY_EXCHANGE_GROUPS = 'X25519MLKEM768';

export const meshAgent = new https.Agent({
  keepAlive: true,
  maxSockets: 64,
  minVersion: 'TLSv1.3',
  ecdhCurve: MESH_KEY_EXCHANGE_GROUPS,
});

export function meshRequest(url, { method = 'GET', headers = {}, body } = {}) {
  return new Promise((resolve, reject) => {
    const req = https.request(url, { method, headers, agent: meshAgent }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks) }));
    });
    req.on('error', reject);
    if (body) req.write(body);
    req.end();
  });
}
