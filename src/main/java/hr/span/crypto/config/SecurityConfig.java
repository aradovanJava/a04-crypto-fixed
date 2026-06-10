package hr.span.crypto.config;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.web.SecurityFilterChain;

/**
 * A04 - ISPRAVLJENA konfiguracija prijenosa.
 *
 * Zastite (CWE-319):
 *  - HSTS ukljucen -> preglednik ubuduce koristi iskljucivo HTTPS (sprjecava downgrade).
 *  - U produkciji uz HSTS ide i stvarni TLS (>= 1.2) + preusmjeravanje HTTP -> HTTPS.
 *
 * (HSTS ima efekt tek preko HTTPS-a; ovdje je ukljucen da pokaze ispravnu konfiguraciju.)
 */
@Configuration
public class SecurityConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
        http
                .authorizeHttpRequests(auth -> auth.anyRequest().permitAll())
                .csrf(csrf -> csrf.disable())
                .headers(headers -> headers
                        .httpStrictTransportSecurity(hsts -> hsts
                                .includeSubDomains(true)
                                .maxAgeInSeconds(31536000)));
        return http.build();
    }
}
