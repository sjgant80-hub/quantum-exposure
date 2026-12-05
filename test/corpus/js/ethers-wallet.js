const { ethers } = require("ethers");

async function attest(message) {
  const wallet = new ethers.Wallet(process.env.ATTESTER_KEY);
  const signature = await wallet.signMessage(message);
  const recovered = ethers.verifyMessage(message, signature);
  if (recovered !== wallet.address) throw new Error('attestation mismatch');
  return { signer: wallet.address, signature };
}

module.exports = { attest };
