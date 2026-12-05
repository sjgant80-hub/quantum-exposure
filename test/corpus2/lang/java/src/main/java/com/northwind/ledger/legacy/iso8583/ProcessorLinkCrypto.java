package com.northwind.ledger.legacy.iso8583;

import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.HexFormat;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * Crypto for the link to the legacy card processor (ISO 8583 over TCP).
 *
 * <p>The processor's interface spec (rev 4.2, 2011) fixes both choices below;
 * we cannot change them from our side. Keys are double-length zone keys
 * delivered as key components and loaded at start-up by {@code ZoneKeyLoader}.
 */
final class ProcessorLinkCrypto {

    private static final String PIN_CIPHER = "DESede/ECB/NoPadding";
    private static final String PIN_KEY_ALGORITHM = "DESede";
    private static final String MAC_ALGORITHM = "HmacMD5";

    private final SecretKeySpec zonePinKey;
    private final SecretKeySpec macKey;

    ProcessorLinkCrypto(byte[] zpkDoubleLength, byte[] macKeyBytes) {
        if (zpkDoubleLength.length != 16) {
            throw new IllegalArgumentException("ZPK must be a 16-byte double-length key");
        }
        // The JCE provider wants K1|K2|K1 for a two-key triple-length key.
        byte[] expanded = Arrays.copyOf(zpkDoubleLength, 24);
        System.arraycopy(zpkDoubleLength, 0, expanded, 16, 8);
        this.zonePinKey = new SecretKeySpec(expanded, PIN_KEY_ALGORITHM);
        this.macKey = new SecretKeySpec(macKeyBytes, MAC_ALGORITHM);
    }

    /** ISO 9564 format 0 PIN block, encrypted under the zone PIN key. */
    byte[] encryptPinBlock(String pin, String pan) throws GeneralSecurityException {
        byte[] clear = isoFormat0(pin, pan);
        try {
            Cipher cipher = Cipher.getInstance(PIN_CIPHER);
            cipher.init(Cipher.ENCRYPT_MODE, zonePinKey);
            return cipher.doFinal(clear);
        } finally {
            Arrays.fill(clear, (byte) 0);
        }
    }

    /** Field 64 MAC over the packed message (bitmap through field 63). */
    byte[] mac(byte[] packedMessage) throws GeneralSecurityException {
        Mac mac = Mac.getInstance(MAC_ALGORITHM);
        mac.init(macKey);
        return Arrays.copyOf(mac.doFinal(packedMessage), 8);
    }

    boolean macMatches(byte[] packedMessage, byte[] field64) throws GeneralSecurityException {
        return MessageDigest.isEqual(mac(packedMessage), field64);
    }

    static byte[] isoFormat0(String pin, String pan) {
        if (pin.length() < 4 || pin.length() > 12 || !pin.chars().allMatch(Character::isDigit)) {
            throw new IllegalArgumentException("PIN must be 4-12 digits");
        }
        if (pan.length() < 13) {
            throw new IllegalArgumentException("PAN too short");
        }
        String pinField = String.format("0%X%s", pin.length(), pin) + "F".repeat(14 - pin.length());
        String panField = "0000" + pan.substring(pan.length() - 13, pan.length() - 1);
        byte[] a = HexFormat.of().parseHex(pinField);
        byte[] b = HexFormat.of().parseHex(panField);
        byte[] block = new byte[8];
        for (int i = 0; i < block.length; i++) {
            block[i] = (byte) (a[i] ^ b[i]);
        }
        return block;
    }
}
