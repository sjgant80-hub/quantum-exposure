package com.example.docsign.pdf;

import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PSSParameterSpec;
import java.time.Clock;
import java.util.HexFormat;
import java.util.Objects;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import com.example.docsign.audit.AuditTrail;
import com.example.docsign.keys.SignerKeys;

/**
 * Signs finished PDFs and records what was signed.
 *
 * <p>The signature covers the exact bytes of the PDF. Separately, a digest of those
 * bytes goes into the audit trail, so that in a dispute we can show the stored
 * document is the one that was signed.
 */
public final class SigningService {

    private static final Logger LOG = LoggerFactory.getLogger(SigningService.class);

    private static final String SIGNATURE_SCHEME = "RSASSA-PSS";
    private static final PSSParameterSpec PSS_PARAMS = new PSSParameterSpec(
            "SHA-256", "MGF1", MGF1ParameterSpec.SHA256, 32, PSSParameterSpec.TRAILER_FIELD_BC);
    private static final String AUDIT_DIGEST = "SHA-256";

    private final SignerKeys keys;
    private final AuditTrail audit;
    private final Clock clock;

    public SigningService(SignerKeys keys, AuditTrail audit, Clock clock) {
        this.keys = Objects.requireNonNull(keys, "keys");
        this.audit = Objects.requireNonNull(audit, "audit");
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    public SignedDocument sign(byte[] pdf, String signerId) throws GeneralSecurityException {
        Objects.requireNonNull(pdf, "pdf");
        PrivateKey key = keys.privateKeyFor(signerId);

        Signature signer = Signature.getInstance(SIGNATURE_SCHEME);
        signer.setParameter(PSS_PARAMS);
        signer.initSign(key);
        signer.update(pdf);
        byte[] signature = signer.sign();

        byte[] digest = MessageDigest.getInstance(AUDIT_DIGEST).digest(pdf);
        audit.recordSigned(signerId, HexFormat.of().formatHex(digest), clock.instant());

        LOG.info("signed document for {} ({} bytes)", signerId, pdf.length);
        return new SignedDocument(pdf, signature, digest);
    }

    public boolean verify(SignedDocument doc, String signerId) throws GeneralSecurityException {
        PublicKey key = keys.publicKeyFor(signerId);

        Signature verifier = Signature.getInstance(SIGNATURE_SCHEME);
        verifier.setParameter(PSS_PARAMS);
        verifier.initVerify(key);
        verifier.update(doc.pdf());
        boolean signatureValid = verifier.verify(doc.signature());

        byte[] current = MessageDigest.getInstance(AUDIT_DIGEST).digest(doc.pdf());
        byte[] recorded = audit.digestFor(signerId, doc.signature()).orElse(new byte[0]);
        boolean unchanged = MessageDigest.isEqual(current, recorded);
        if (!unchanged) {
            LOG.warn("document for {} does not match its audit record", signerId);
        }
        return signatureValid && unchanged;
    }

    public record SignedDocument(byte[] pdf, byte[] signature, byte[] digest) {
    }
}
