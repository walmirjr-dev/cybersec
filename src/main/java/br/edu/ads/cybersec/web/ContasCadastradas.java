package br.edu.ads.cybersec.web;

import org.springframework.context.annotation.Profile;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;

import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Pattern;

@Profile("!importacao")
@Service
class ContasCadastradas {
    static final String FORMATO_USUARIO = "[a-zA-Z0-9._-]{3,32}";
    private static final Pattern USUARIO_VALIDO = Pattern.compile(FORMATO_USUARIO);
    private static final Set<String> RESERVADOS = Set.of("consulta", "admin", "walmir");

    private final JdbcClient jdbc;
    private final PasswordEncoder encoder;

    ContasCadastradas(JdbcClient jdbc, PasswordEncoder encoder) {
        this.jdbc = jdbc;
        this.encoder = encoder;
    }

    String cadastrar(String nome, String senha) {
        if (senha.getBytes(StandardCharsets.UTF_8).length > 72) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "cadastro.senha");
        }
        String usuario = nome.toLowerCase(Locale.ROOT);
        if (RESERVADOS.contains(usuario)) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "cadastro.usuario.indisponivel");
        }
        int inseridos = jdbc.sql("""
                insert into usuarios (usuario, senha_hash)
                values (:usuario, :senha)
                on conflict (usuario) do nothing
                """)
                .param("usuario", usuario)
                .param("senha", encoder.encode(senha))
                .update();
        if (inseridos == 0) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "cadastro.usuario.indisponivel");
        }
        return usuario;
    }

    UserDetails carregar(String nome) {
        if (!USUARIO_VALIDO.matcher(nome).matches()) {
            throw new UsernameNotFoundException(nome);
        }
        String usuario = nome.toLowerCase(Locale.ROOT);
        if (RESERVADOS.contains(usuario)) {
            throw new UsernameNotFoundException(usuario);
        }
        return jdbc.sql("select senha_hash from usuarios where usuario = :usuario")
                .param("usuario", usuario)
                .query(String.class)
                .optional()
                .map(hash -> User.withUsername(usuario).password(hash).roles("CONSULTA").build())
                .orElseThrow(() -> new UsernameNotFoundException(usuario));
    }
}
