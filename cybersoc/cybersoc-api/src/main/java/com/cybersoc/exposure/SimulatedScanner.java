package com.cybersoc.exposure;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.List;

/**
 * SIMULATED vulnerability scanner. Nothing is probed: a catalogue entry "affects" an asset of a listed type when the
 * first 16 bits of {@code md5(hostname|externalId)} modulo 100 fall below {@link #RATE}. Deterministic, so a rescan finds
 * the same issues, and reproducible in SQL (the demo seed uses the same rule):
 * {@code ('x' || substr(md5(hostname || '|' || external_id), 1, 4))::bit(16)::int % 100 < 12}.
 */
public final class SimulatedScanner {

    public static final int RATE = 12;

    private SimulatedScanner() {}

    public static boolean finds(String hostname, String assetType, String externalId, List<String> affectedTypes) {
        return affectedTypes.contains(assetType) && bucket(hostname, externalId) < RATE;
    }

    static int bucket(String hostname, String externalId) {
        try {
            byte[] digest = MessageDigest.getInstance("MD5")
                    .digest((hostname + "|" + externalId).getBytes(StandardCharsets.UTF_8));
            return Integer.parseInt(HexFormat.of().formatHex(digest).substring(0, 4), 16) % 100;
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
