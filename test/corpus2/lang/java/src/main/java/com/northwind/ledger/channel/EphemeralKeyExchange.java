package com.northwind.ledger.channel;

import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.X509EncodedKeySpec;

import javax.crypto.KeyAgreement;

/**
 * One side of the branch-terminal key exchange. Each terminal session makes a
 * fresh key pair, sends {@link #publicKeyEncoded()}, receives the server's,
 * and hands the agreed secret to {@code SessionKeys.derive}.
 */
public final class EphemeralKeyExchange {

    static final String CURVE = "secp384r1";
    private static final String KEY_ALGORITHM = "EC";
    private static final String AGREEMENT_ALGORITHM = "ECDH";

    private final KeyPair local;
    private boolean used;

    public EphemeralKeyExchange() throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance(KEY_ALGORITHM);
        generator.initialize(new ECGenParameterSpec(CURVE), new SecureRandom());
        this.local = generator.generateKeyPair();
    }

    /** SubjectPublicKeyInfo DER, as the terminal firmware expects it. */
    public byte[] publicKeyEncoded() {
        return local.getPublic().getEncoded();
    }

    public synchronized byte[] agree(byte[] peerSpkiDer) throws GeneralSecurityException {
        if (used) {
            throw new IllegalStateException("ephemeral key already used; create a new exchange");
        }
        PublicKey peer = KeyFactory.getInstance(KEY_ALGORITHM)
                .generatePublic(new X509EncodedKeySpec(peerSpkiDer));

        KeyAgreement agreement = KeyAgreement.getInstance(AGREEMENT_ALGORITHM);
        agreement.init(local.getPrivate());
        agreement.doPhase(peer, true);
        used = true;
        return agreement.generateSecret();
    }
}
