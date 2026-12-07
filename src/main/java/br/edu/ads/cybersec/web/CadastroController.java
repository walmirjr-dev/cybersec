package br.edu.ads.cybersec.web;

import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import org.springframework.context.annotation.Profile;
import org.springframework.http.HttpStatus;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

@Profile("!importacao")
@RestController
class CadastroController {
    private final ContasCadastradas contas;

    CadastroController(ContasCadastradas contas) {
        this.contas = contas;
    }

    @GetMapping("/api/csrf")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    void iniciarCsrf(CsrfToken token) {
        token.getToken();
    }

    @PostMapping("/api/cadastro")
    @ResponseStatus(HttpStatus.CREATED)
    Conta criada(@Valid @RequestBody Cadastro dados) {
        return new Conta(contas.cadastrar(dados.usuario(), dados.senha()));
    }

    record Cadastro(
            @NotBlank(message = "{cadastro.usuario}")
            @Pattern(regexp = ContasCadastradas.FORMATO_USUARIO, message = "{cadastro.usuario}") String usuario,
            @NotBlank(message = "{cadastro.senha}")
            @Size(min = 12, max = 72, message = "{cadastro.senha}") String senha) {}

    record Conta(String usuario) {}
}
