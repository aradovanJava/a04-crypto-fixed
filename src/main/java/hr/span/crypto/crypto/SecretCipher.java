package hr.span.crypto.crypto;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Base64;

/**
 * A04 - ISPRAVLJENA enkripcija podataka.
 *
 * Zastite:
 *  - CWE-327: AES-256 u GCM nacinu rada (autentificirana enkripcija - povjerljivost + integritet).
 *  - CWE-329: SLUCAJAN IV (nonce) za svaku enkripciju, generiran SecureRandomom.
 *  - CWE-321: kljuc dolazi iz okolinske varijable (APP_CRYPTO_KEY), ne iz koda.
 *
 * IV se sprema zajedno sa sifratom (prvih 12 bajtova) - IV ne mora biti tajan, ali
 * se NIKAD ne smije ponoviti za isti kljuc (zato slucajan po operaciji).
 */
public final class SecretCipher {

    private static final int IV_LENGTH = 12;          // 96 bita - preporuceno za GCM
    private static final int GCM_TAG_LENGTH = 128;    // bita
    private static final SecureRandom RANDOM = new SecureRandom();

    private SecretCipher() {
    }

    private static SecretKeySpec loadKey() {
        // CWE-321: kljuc iz okoline (Base64, 32 bajta za AES-256). Default samo za lokalni demo.
        String b64 = System.getenv().getOrDefault("APP_CRYPTO_KEY",
                Base64.getEncoder().encodeToString("0123456789abcdef0123456789abcdef".getBytes(StandardCharsets.UTF_8)));
        byte[] keyBytes = Base64.getDecoder().decode(b64);
        return new SecretKeySpec(keyBytes, "AES");
    }

    public static String encrypt(String plaintext) {
        try {
            byte[] iv = new byte[IV_LENGTH];
            RANDOM.nextBytes(iv);                       // CWE-329: slucajan IV po operaciji

            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, loadKey(), new GCMParameterSpec(GCM_TAG_LENGTH, iv));
            byte[] encrypted = cipher.doFinal(plaintext.getBytes(StandardCharsets.UTF_8));

            // Spoji IV + sifrat pa Base64 (IV se cuva uz sifrat)
            byte[] combined = new byte[iv.length + encrypted.length];
            System.arraycopy(iv, 0, combined, 0, iv.length);
            System.arraycopy(encrypted, 0, combined, iv.length, encrypted.length);
            return Base64.getEncoder().encodeToString(combined);
        } catch (Exception e) {
            throw new IllegalStateException("Enkripcija nije uspjela", e);
        }
    }

    public static String decrypt(String combinedBase64) {
        try {
            byte[] combined = Base64.getDecoder().decode(combinedBase64);
            byte[] iv = new byte[IV_LENGTH];
            byte[] encrypted = new byte[combined.length - IV_LENGTH];
            System.arraycopy(combined, 0, iv, 0, IV_LENGTH);
            System.arraycopy(combined, IV_LENGTH, encrypted, 0, encrypted.length);

            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, loadKey(), new GCMParameterSpec(GCM_TAG_LENGTH, iv));
            byte[] decrypted = cipher.doFinal(encrypted);  // GCM ovdje provjerava integritet
            return new String(decrypted, StandardCharsets.UTF_8);
        } catch (Exception e) {
            throw new IllegalStateException("Dekripcija nije uspjela (moguca izmjena sifrata)", e);
        }
    }
}
