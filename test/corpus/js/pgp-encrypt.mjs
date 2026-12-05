import * as openpgp from 'openpgp';

export async function encryptForRecipient(text, recipientArmored, senderArmored, passphrase) {
  const encryptionKeys = await openpgp.readKey({ armoredKey: recipientArmored });
  const signingKeys = await openpgp.decryptKey({
    privateKey: await openpgp.readPrivateKey({ armoredKey: senderArmored }),
    passphrase,
  });
  const message = await openpgp.createMessage({ text });
  return openpgp.encrypt({ message, encryptionKeys, signingKeys });
}
