package hr.span.crypto.crypto;

import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.spec.KeySpec;
import java.util.Base64;

/**
 * A04 - ISPRAVLJENO hashiranje lozinki.
 *
 * Zastite:
 *  - CWE-327/328: PBKDF2-HMAC-SHA-256 umjesto MD5 (adaptivna, jednosmjerna funkcija).
 *  - CWE-759: slucajna sol po lozinki -> jednaki ulazi daju razlicite hasheve.
 *  - CWE-916: visok rad faktor (210_000 iteracija po OWASP smjernici) -> spor brute-force.
 *
 * Format pohrane: iteracije:solBase64:hashBase64
 * (OWASP preporucuje i Argon2/scrypt; PBKDF2-HMAC-SHA je dostupan u cistom JDK-u.)
 */
public final class PasswordHasher {

    private static final int ITERATIONS = 210_000;
    private static final int KEY_LENGTH = 256;
    private static final SecureRandom RANDOM = new SecureRandom();

    private PasswordHasher() {
    }

    public static String hash(String plain) {
        byte[] salt = new byte[16];
        RANDOM.nextBytes(salt);
        byte[] hash = pbkdf2(plain.toCharArray(), salt, ITERATIONS);
        return ITERATIONS + ":"
                + Base64.getEncoder().encodeToString(salt) + ":"
                + Base64.getEncoder().encodeToString(hash);
    }

    public static boolean verify(String plain, String stored) {
        String[] parts = stored.split(":");
        if (parts.length != 3) {
            return false;
        }
        int iterations = Integer.parseInt(parts[0]);
        byte[] salt = Base64.getDecoder().decode(parts[1]);
        byte[] expected = Base64.getDecoder().decode(parts[2]);
        byte[] actual = pbkdf2(plain.toCharArray(), salt, iterations);
        // Usporedba otporna na timing napade
        return MessageDigest.isEqual(expected, actual);
    }

    private static byte[] pbkdf2(char[] password, byte[] salt, int iterations) {
        try {
            KeySpec spec = new PBEKeySpec(password, salt, iterations, KEY_LENGTH);
            SecretKeyFactory factory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
            return factory.generateSecret(spec).getEncoded();
        } catch (Exception e) {
            throw new IllegalStateException("PBKDF2 hashiranje nije uspjelo", e);
        }
    }
}
