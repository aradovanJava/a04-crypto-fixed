package hr.span.crypto.crypto;

import java.security.SecureRandom;
import java.util.Base64;

/**
 * A04 - ISPRAVLJENO generiranje tokena.
 *
 * Zastite:
 *  - CWE-338: SecureRandom je kriptografski siguran PRNG (CSPRNG).
 *  - CWE-337: NE postavljamo sjeme rucno - SecureRandom se sam sije iz sigurnog izvora
 *    entropije OS-a. (Rucno sjeme bi smanjilo nepredvidljivost.)
 *  - CWE-334: dovoljno velik prostor (32 slucajna bajta = 256 bita).
 */
public final class TokenGenerator {

    private static final SecureRandom RANDOM = new SecureRandom();

    private TokenGenerator() {
    }

    public static String newToken() {
        byte[] bytes = new byte[32];          // 256 bita entropije
        RANDOM.nextBytes(bytes);
        // URL-safe Base64 bez paddinga - pogodno za tokene u URL-u/zaglavlju
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }
}
