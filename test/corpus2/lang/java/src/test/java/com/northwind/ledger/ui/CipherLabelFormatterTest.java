package com.northwind.ledger.ui;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

/**
 * The "Connections" admin page shows what each partner link negotiated, as
 * reported by the gateway's access log. The formatter only turns those raw
 * identifiers into readable labels and badge classes.
 */
class CipherLabelFormatterTest {

    private final CipherLabelFormatter formatter = new CipherLabelFormatter();

    @ParameterizedTest(name = "{0} -> {1}")
    @CsvSource({
        "TLS_AES_256_GCM_SHA384,                 AES-256-GCM / SHA-384",
        "TLS_CHACHA20_POLY1305_SHA256,           ChaCha20-Poly1305 / SHA-256",
        "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,  ECDHE-RSA / AES-128-GCM / SHA-256",
        "TLS_RSA_WITH_3DES_EDE_CBC_SHA,          RSA / 3DES-EDE-CBC / SHA-1",
    })
    void formatsNegotiatedSuiteForConnectionsPage(String raw, String expected) {
        assertEquals(expected, formatter.label(raw));
    }

    @Test
    @DisplayName("SHA1withRSA gets the weak badge")
    void sha1WithRsaIsFlaggedWeak() {
        assertEquals("badge badge--weak", formatter.badgeClass("SHA1withRSA"));
    }

    @Test
    @DisplayName("HmacMD5 and RC4 are shown as broken, not merely weak")
    void brokenAlgorithmsGetBrokenBadge() {
        assertEquals("badge badge--broken", formatter.badgeClass("HmacMD5"));
        assertEquals("badge badge--broken", formatter.badgeClass("RC4"));
    }

    @Test
    void hybridGroupIsRecognisedAsPostQuantum() {
        assertTrue(formatter.isPostQuantum("X25519MLKEM768"));
        assertFalse(formatter.isPostQuantum("secp256r1"));
    }

    @Test
    void unknownIdentifiersAreEchoedUnchanged() {
        assertEquals("FOO_BAR", formatter.label("FOO_BAR"));
        assertEquals("badge", formatter.badgeClass("FOO_BAR"));
    }
}
