package com.northwind.ledger.signing;

import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.PSSParameterSpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Objects;

/**
 * Signs settlement statements before they are sent to the clearing bank.
 *
 * <p>The bank's verifier is fixed on its side: probabilistic padding, SHA-256
 * for both the message digest and MGF1, 32-byte salt. Do not change the
 * parameters below without a signed change request from the bank.
 */
public final class DocumentSigner {

    static final String KEY_ALGORITHM = "RSA";
    static final int KEY_SIZE = 3072;
    static final String SIGNATURE_ALGORITHM = "RSASSA-PSS";
    static final PSSParameterSpec PSS_PARAMS = new PSSParameterSpec(
            "SHA-256", "MGF1", MGF1ParameterSpec.SHA256, 32, PSSParameterSpec.TRAILER_FIELD_BC);

    private final PrivateKey signingKey;

    /** @param pkcs8Der the private key as unwrapped from the KMS at start-up */
    public DocumentSigner(byte[] pkcs8Der) throws GeneralSecurityException {
        Objects.requireNonNull(pkcs8Der, "pkcs8Der");
        this.signingKey = KeyFactory.getInstance(KEY_ALGORITHM)
                .generatePrivate(new PKCS8EncodedKeySpec(pkcs8Der));
    }

    /** Fresh key pair for a rotation ceremony; the private half goes straight to the KMS import job. */
    public static KeyPair newKeyPair() throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance(KEY_ALGORITHM);
        generator.initialize(KEY_SIZE);
        return generator.generateKeyPair();
    }

    public byte[] sign(byte[] statement) throws GeneralSecurityException {
        Objects.requireNonNull(statement, "statement");
        Signature signer = Signature.getInstance(SIGNATURE_ALGORITHM);
        signer.setParameter(PSS_PARAMS);
        signer.initSign(signingKey);
        signer.update(statement);
        return signer.sign();
    }

    public static boolean verify(byte[] spkiDer, byte[] statement, byte[] signature)
            throws GeneralSecurityException {
        PublicKey publicKey = KeyFactory.getInstance(KEY_ALGORITHM)
                .generatePublic(new X509EncodedKeySpec(spkiDer));
        Signature verifier = Signature.getInstance(SIGNATURE_ALGORITHM);
        verifier.setParameter(PSS_PARAMS);
        verifier.initVerify(publicKey);
        verifier.update(statement);
        return verifier.verify(signature);
    }
}
