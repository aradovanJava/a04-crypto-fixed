package hr.span.crypto.web;

import hr.span.crypto.crypto.PasswordHasher;
import hr.span.crypto.crypto.SecretCipher;
import hr.span.crypto.crypto.TokenGenerator;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;

/**
 * Ekran koji za isti unos prikazuje rezultate ISPRAVLJENIH kripto operacija.
 * Prikazujemo DVA hasha istog unosa da se vidi da su razliciti (zbog slucajne soli),
 * a verify svejedno radi.
 */
@Controller
public class DemoController {

    @GetMapping("/")
    public String home(@RequestParam(defaultValue = "tajna123") String text, Model model) {
        model.addAttribute("text", text);

        // Dva hasha istog unosa - razliciti zbog slucajne soli, ali oba verificiraju
        String hash1 = PasswordHasher.hash(text);
        String hash2 = PasswordHasher.hash(text);
        model.addAttribute("passwordHash1", hash1);
        model.addAttribute("passwordHash2", hash2);
        model.addAttribute("verifyOk", PasswordHasher.verify(text, hash1));

        String encrypted = SecretCipher.encrypt(text);
        model.addAttribute("encrypted", encrypted);
        model.addAttribute("decrypted", SecretCipher.decrypt(encrypted));

        model.addAttribute("token1", TokenGenerator.newToken());
        model.addAttribute("token2", TokenGenerator.newToken());

        return "demo";
    }
}
