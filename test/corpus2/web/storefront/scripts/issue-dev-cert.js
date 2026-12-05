#!/usr/bin/env node
'use strict';

/**
 * Issues a localhost certificate signed by the team's shared development root,
 * so `npm run dev:https` works without browser warnings once the root is trusted.
 *
 *   node scripts/issue-dev-cert.js                 -> localhost + 127.0.0.1
 *   node scripts/issue-dev-cert.js shop.localhost  -> custom names
 *
 * The development root lives next to this script so every laptop trusts the same one.
 * It is never used outside local development.
 */

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const forge = require('node-forge');

const ROOT_DIR = path.join(__dirname, 'dev-ca');
const ROOT_CERT_PATH = path.join(ROOT_DIR, 'larkspur-dev-root.crt');
const ROOT_KEY_PATH = path.join(ROOT_DIR, 'larkspur-dev-root.key');

const OUT_DIR = path.join(os.homedir(), '.larkspur-devcerts');
const LEAF_BITS = 2048;
const VALID_DAYS = 397;

function loadRoot() {
  try {
    return {
      rootCert: forge.pki.certificateFromPem(fs.readFileSync(ROOT_CERT_PATH, 'utf8')),
      rootKey: forge.pki.privateKeyFromPem(fs.readFileSync(ROOT_KEY_PATH, 'utf8')),
    };
  } catch (err) {
    console.error(`could not read the dev root from ${ROOT_DIR}: ${err.message}`);
    process.exit(1);
  }
}

function altName(host) {
  return /^[\d.]+$/.test(host) ? { type: 7, ip: host } : { type: 2, value: host };
}

function issueLeaf(hostnames, { rootCert, rootKey }) {
  const keys = forge.pki.rsa.generateKeyPair({ bits: LEAF_BITS, e: 0x10001 });
  const cert = forge.pki.createCertificate();

  cert.publicKey = keys.publicKey;
  cert.serialNumber = '01' + forge.util.bytesToHex(forge.random.getBytesSync(15));
  cert.validity.notBefore = new Date(Date.now() - 60_000);
  cert.validity.notAfter = new Date(Date.now() + VALID_DAYS * 86_400_000);
  cert.setSubject([
    { name: 'commonName', value: hostnames[0] },
    { name: 'organizationName', value: 'Larkspur Local Development' },
  ]);
  cert.setIssuer(rootCert.subject.attributes);
  cert.setExtensions([
    { name: 'basicConstraints', cA: false },
    { name: 'keyUsage', digitalSignature: true, keyEncipherment: true },
    { name: 'extKeyUsage', serverAuth: true },
    { name: 'subjectAltName', altNames: hostnames.map(altName) },
  ]);
  cert.sign(rootKey, forge.md.sha256.create());

  return {
    certPem: forge.pki.certificateToPem(cert),
    keyPem: forge.pki.privateKeyToPem(keys.privateKey),
  };
}

function main() {
  const hosts = process.argv.slice(2);
  if (hosts.length === 0) hosts.push('localhost', '127.0.0.1');

  const leaf = issueLeaf(hosts, loadRoot());

  fs.mkdirSync(OUT_DIR, { recursive: true, mode: 0o700 });
  fs.writeFileSync(path.join(OUT_DIR, `${hosts[0]}.crt`), leaf.certPem);
  fs.writeFileSync(path.join(OUT_DIR, `${hosts[0]}.key`), leaf.keyPem, { mode: 0o600 });
  console.log(`wrote ${hosts[0]}.crt and ${hosts[0]}.key to ${OUT_DIR}`);
}

main();
