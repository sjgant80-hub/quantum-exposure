package com.example.docsign.archive;

import java.io.IOException;
import java.io.InputStream;
import java.security.GeneralSecurityException;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.DESKeySpec;

import org.bouncycastle.openpgp.PGPCompressedData;
import org.bouncycastle.openpgp.PGPException;
import org.bouncycastle.openpgp.PGPPublicKey;
import org.bouncycastle.openpgp.PGPPublicKeyRingCollection;
import org.bouncycastle.openpgp.PGPSignature;
import org.bouncycastle.openpgp.PGPSignatureList;
import org.bouncycastle.openpgp.PGPUtil;
import org.bouncycastle.openpgp.jcajce.JcaPGPObjectFactory;
import org.bouncycastle.openpgp.operator.jcajce.JcaKeyFingerprintCalculator;
import org.bouncycastle.openpgp.operator.jcajce.JcaPGPContentVerifierBuilderProvider;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * One-off importer for the pre-2012 document archive ("DocStore 2").
 *
 * DocStore 2 kept every blob encrypted under a single site key and detached-signed
 * each nightly manifest with the archivist's GnuPG key. We import once, re-sign
 * everything through SigningService, and then this class can be deleted.
 */
public class LegacyArchiveImporter {

    private static final Logger log = LoggerFactory.getLogger(LegacyArchiveImporter.class);

    private static final String BLOB_KEY_ALGORITHM = "DES";
    private static final String BLOB_TRANSFORM = "DES/ECB/PKCS5Padding";

    private final byte[] siteKey; // 8 bytes, read from the vault by ImportJob
    private final PGPPublicKeyRingCollection archivistKeys;

    public LegacyArchiveImporter(byte[] siteKey, InputStream archivistPublicRing)
            throws IOException, PGPException {
        this.siteKey = siteKey.clone();
        this.archivistKeys = new PGPPublicKeyRingCollection(
                PGPUtil.getDecoderStream(archivistPublicRing), new JcaKeyFingerprintCalculator());
    }

    public byte[] decryptBlob(byte[] stored) throws GeneralSecurityException {
        SecretKey key = SecretKeyFactory.getInstance(BLOB_KEY_ALGORITHM)
                .generateSecret(new DESKeySpec(siteKey));
        Cipher cipher = Cipher.getInstance(BLOB_TRANSFORM);
        cipher.init(Cipher.DECRYPT_MODE, key);
        return cipher.doFinal(stored);
    }

    public boolean manifestIsAuthentic(byte[] manifest, InputStream detachedSignature) throws IOException {
        try {
            JcaPGPObjectFactory factory = new JcaPGPObjectFactory(PGPUtil.getDecoderStream(detachedSignature));
            Object first = factory.nextObject();
            if (first instanceof PGPCompressedData compressed) {
                first = new JcaPGPObjectFactory(compressed.getDataStream()).nextObject();
            }
            if (!(first instanceof PGPSignatureList signatures) || signatures.isEmpty()) {
                log.warn("manifest signature file holds no signature");
                return false;
            }

            PGPSignature sig = signatures.get(0);
            PGPPublicKey signer = archivistKeys.getPublicKey(sig.getKeyID());
            if (signer == null) {
                log.warn("manifest signed by unknown key {}", Long.toHexString(sig.getKeyID()));
                return false;
            }

            sig.init(new JcaPGPContentVerifierBuilderProvider().setProvider("BC"), signer);
            sig.update(manifest);
            return sig.verify();
        } catch (PGPException e) {
            log.warn("could not check manifest signature", e);
            return false;
        }
    }
}
