# A04:2025 Cryptographic Failures — ISPRAVLJENA verzija

Ista aplikacija kao `a04-crypto-vulnerable`, ali s ispravnom kriptografijom (sve iz JDK-a).

## Pokretanje

```bash
# Ključ za enkripciju iz okoline (Base64, 32 bajta za AES-256). Default postoji za lokalni demo.
APP_CRYPTO_KEY=$(printf '0123456789abcdef0123456789abcdef' | base64) mvn spring-boot:run
```
Aplikacija na <http://localhost:8080>.

## Što je popravljeno

| # | Greška | Ispravak | Datoteka |
|---|--------|----------|----------|
| 1 | MD5 bez soli | PBKDF2-HMAC-SHA-256, slučajna sol, 210k iteracija | `crypto/PasswordHasher.java` |
| 2 | DES/ECB, hardkodiran ključ | AES-256/GCM, slučajan IV, ključ iz okoline | `crypto/SecretCipher.java` |
| 3 | java.util.Random + sjeme | SecureRandom (CSPRNG), 256 bita, bez ručnog sjemena | `crypto/TokenGenerator.java` |
| 4 | Bez HSTS-a | HSTS uključen (uz TLS u produkciji) | `config/SecurityConfig.java` |

## Što ćeš vidjeti

- **Hash:** ista lozinka daje **različit** hash svaki put (slučajna sol), ali `verify()` vraća `true`.
- **Enkripcija:** svaki šifrat ima slučajan IV (mijenja se svaki put); AES-GCM štiti i integritet.
- **Tokeni:** dugi, nepredvidljivi (256 bita), drugačiji svaki put.

## Ključne OWASP preporuke primijenjene ovdje

- Pohrana lozinki: adaptivna, soljena funkcija s rad faktorom (PBKDF2; OWASP navodi i Argon2/scrypt).
- Autentificirana enkripcija (AES-GCM) umjesto samo enkripcije; izbjegavanje ECB/CBC.
- Slučajan IV po operaciji, nikad ponovljen za isti ključ.
- Kriptografska slučajnost (CSPRNG) bez predvidljivog sjemena.
- Ključevi iz okoline/HSM-a, ne iz koda; TLS ≥ 1.2 + HSTS za prijenos.

## Napomena o ključu i produkciji
Demo ključ ima default vrijednost radi lakšeg pokretanja. U stvarnom sustavu ključ dolazi
isključivo iz tajne pohrane (vault / HSM / okolinske varijable), nikad iz repozitorija,
te se rotira. HSTS ima puni efekt tek preko stvarnog HTTPS-a.
