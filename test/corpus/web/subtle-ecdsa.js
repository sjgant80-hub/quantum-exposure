const params = { name: "ECDSA", namedCurve: "P-384" };

export async function makeDeviceKey() {
  return window.crypto.subtle.generateKey(params, false, ["sign", "verify"]);
}

export async function signChallenge(privateKey, challenge) {
  return window.crypto.subtle.sign(
    { name: "ECDSA", hash: { name: "SHA-384" } },
    privateKey,
    new TextEncoder().encode(challenge),
  );
}
