const subtle = window.crypto.subtle;

export async function agree(peerPublicKey) {
  const mine = await subtle.generateKey({ name: 'X25519' }, false, ['deriveBits']);
  const bits = await subtle.deriveBits({ name: 'X25519', public: peerPublicKey }, mine.privateKey, 256);
  return { bits, publicKey: mine.publicKey };
}

export async function signHello(data) {
  const id = await subtle.generateKey('Ed25519', true, ['sign', 'verify']);
  const sig = await subtle.sign('Ed25519', id.privateKey, data);
  return { sig, pub: await subtle.exportKey('raw', id.publicKey) };
}
