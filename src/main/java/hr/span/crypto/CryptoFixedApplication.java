package hr.span.crypto;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

/**
 * OWASP A04:2025 - Cryptographic Failures: ISPRAVLJENA verzija.
 *
 * PBKDF2 sa soli za lozinke, AES-GCM (autentificirana enkripcija) sa slucajnim IV-om,
 * SecureRandom za tokene, kljuc iz okoline, HSTS ukljucen. Sve iskljucivo JDK kriptografija.
 */
@SpringBootApplication
public class CryptoFixedApplication {
    public static void main(String[] args) {
        SpringApplication.run(CryptoFixedApplication.class, args);
    }
}
