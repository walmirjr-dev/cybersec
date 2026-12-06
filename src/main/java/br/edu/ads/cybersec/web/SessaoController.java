package br.edu.ads.cybersec.web;

import io.swagger.v3.oas.annotations.security.SecurityRequirement;
import org.springframework.context.annotation.Profile;
import org.springframework.security.core.Authentication;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

@Profile("!importacao")
@RestController
@SecurityRequirement(name = "basic")
class SessaoController {
    @GetMapping("/api/sessao")
    Sessao consultar(Authentication usuario, CsrfToken token) {
        token.getToken(); // Materializa o cookie que será devolvido às requisições de escrita.
        boolean admin = usuario.getAuthorities().stream()
                .anyMatch(papel -> papel.getAuthority().equals("ROLE_ADMIN"));
        return new Sessao(usuario.getName(), admin);
    }

    record Sessao(String usuario, boolean admin) {}
}
