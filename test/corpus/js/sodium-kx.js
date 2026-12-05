const _sodium = require('libsodium-wrappers');

async function openSession(clientPk, clientSk, serverPk) {
  await _sodium.ready;
  const sodium = _sodium;
  const { sharedRx, sharedTx } = sodium.crypto_kx_client_session_keys(clientPk, clientSk, serverPk);

  return {
    send(msg) {
      const nonce = sodium.randombytes_buf(sodium.crypto_aead_chacha20poly1305_ietf_NPUBBYTES);
      const ct = sodium.crypto_aead_chacha20poly1305_ietf_encrypt(msg, null, null, nonce, sharedTx);
      return { nonce, ct };
    },
    receive({ nonce, ct }) {
      return sodium.crypto_aead_chacha20poly1305_ietf_decrypt(null, ct, null, nonce, sharedRx);
    },
  };
}

module.exports = { openSession };
