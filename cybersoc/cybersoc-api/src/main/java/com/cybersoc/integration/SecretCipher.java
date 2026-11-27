package com.cybersoc.integration;

import com.cybersoc.common.exception.BusinessException;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.HexFormat;
import java.util.Map;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;

/**
 * Encrypts connector secrets (API keys, client secrets) with AES-256-GCM before they reach the database.
 *
 * <p>The key comes from {@code cybersoc.integrations.secret-key} (environment variable {@code CONNECTOR_SECRET_KEY}),
 * any string of at least 32 characters; the AES key is its SHA-256. There is no default: without a key the platform
 * runs normally but refuses to store secrets ({@code SECRET_STORAGE_UNAVAILABLE}). Ciphertext format:
 * {@code v1:} + base64(12-byte IV ‖ ciphertext ‖ tag); the integration id is bound as associated data, so a
 * ciphertext copied to another integration does not decrypt.
 */
@Component
public class SecretCipher {

    private static final int IV_BYTES = 12;
    private static final int TAG_BITS = 128;

    private final SecretKeySpec key;
    private final ObjectMapper json;
    private final SecureRandom random = new SecureRandom();

    public SecretCipher(@Value("${cybersoc.integrations.secret-key:}") String secret, ObjectMapper json) {
        this.json = json;
        this.key = secret == null || secret.length() < 32 ? null : new SecretKeySpec(sha256(secret), "AES");
    }

    public boolean available() {
        return key != null;
    }

    public String encrypt(Map<String, String> secrets, String associatedData) {
        if (key == null) {
            throw new BusinessException(HttpStatus.CONFLICT, "SECRET_STORAGE_UNAVAILABLE",
                    "Connector secrets cannot be stored: the server has no CONNECTOR_SECRET_KEY configured.");
        }
        try {
            byte[] iv = new byte[IV_BYTES];
            random.nextBytes(iv);
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(TAG_BITS, iv));
            cipher.updateAAD(associatedData.getBytes(StandardCharsets.UTF_8));
            byte[] sealed = cipher.doFinal(json.writeValueAsBytes(secrets));
            return "v1:" + Base64.getEncoder().encodeToString(ByteBuffer.allocate(iv.length + sealed.length).put(iv).put(sealed).array());
        } catch (GeneralSecurityException | JsonProcessingException e) {
            throw new IllegalStateException("Could not encrypt connector secrets", e);
        }
    }

    /** Decrypted secrets; empty when there are none or no key is configured (callers then run without them). */
    public Map<String, String> decrypt(String ciphertext, String associatedData) {
        if (ciphertext == null || key == null) {
            return Map.of();
        }
        try {
            byte[] data = Base64.getDecoder().decode(ciphertext.substring(3));
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(TAG_BITS, data, 0, IV_BYTES));
            cipher.updateAAD(associatedData.getBytes(StandardCharsets.UTF_8));
            byte[] plain = cipher.doFinal(data, IV_BYTES, data.length - IV_BYTES);
            return json.readValue(plain, new TypeReference<Map<String, String>>() {});
        } catch (GeneralSecurityException | java.io.IOException | IllegalArgumentException e) {
            throw new IllegalStateException("Connector secrets could not be decrypted (wrong key or tampered data)", e);
        }
    }

    /** SHA-256 hex, used for ingest tokens. */
    public static String hash(String token) {
        return HexFormat.of().formatHex(sha256(token));
    }

    /** A new ingest token: "csi_" + 32 random bytes (base64url). */
    public String newToken() {
        byte[] bytes = new byte[32];
        random.nextBytes(bytes);
        return "csi_" + Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    private static byte[] sha256(String text) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(text.getBytes(StandardCharsets.UTF_8));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }
}
