'use strict';

const { Client } = require('ssh2');

const log = require('./log');

// Host keys are pinned per host (base64 of the raw public key blob), injected by
// the deploy pipeline. A host that is not in the map is never connected to.
const PINNED_HOST_KEYS = new Map(Object.entries(JSON.parse(process.env.DEPLOY_HOST_KEYS || '{}')));

const SSH_ALGORITHMS = {
  serverHostKey: ['ssh-ed25519'],
};

const READY_TIMEOUT_MS = 20_000;

function connect(host) {
  const pinned = PINNED_HOST_KEYS.get(host);
  if (!pinned) return Promise.reject(new Error(`no pinned host key for ${host}`));

  return new Promise((resolve, reject) => {
    const conn = new Client();
    conn
      .on('ready', () => resolve(conn))
      .on('error', reject)
      .connect({
        host,
        port: 22,
        username: 'deploy',
        agent: process.env.SSH_AUTH_SOCK,
        algorithms: SSH_ALGORITHMS,
        hostVerifier: (key) => key.equals(Buffer.from(pinned, 'base64')),
        readyTimeout: READY_TIMEOUT_MS,
      });
  });
}

function run(conn, command) {
  return new Promise((resolve, reject) => {
    conn.exec(command, (err, stream) => {
      if (err) return reject(err);
      let stderr = '';
      stream
        .on('close', (code) => (code === 0 ? resolve() : reject(new Error(`${command} exited ${code}: ${stderr}`))))
        .on('data', (d) => log.debug(String(d).trimEnd()))
        .stderr.on('data', (d) => {
          stderr += d;
        });
    });
  });
}

async function deploy(hosts, ref) {
  if (!/^[\w./-]+$/.test(ref)) throw new Error(`refusing suspicious ref: ${ref}`);
  for (const host of hosts) {
    const conn = await connect(host);
    try {
      log.info(`deploying ${ref} to ${host}`);
      await run(conn, `cd /srv/app && ./bin/deploy ${ref}`);
    } finally {
      conn.end();
    }
  }
}

module.exports = { deploy };
