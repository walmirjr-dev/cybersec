package br.edu.ads.cybersec.web;

import com.fasterxml.jackson.databind.ObjectMapper;
import io.swagger.v3.oas.annotations.enums.SecuritySchemeType;
import io.swagger.v3.oas.annotations.security.SecurityScheme;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.MessageSource;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Profile;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.provisioning.InMemoryUserDetailsManager;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.session.NullAuthenticatedSessionStrategy;
import org.springframework.security.web.csrf.CookieCsrfTokenRepository;
import org.springframework.security.web.csrf.CsrfTokenRequestAttributeHandler;
import org.springframework.util.Assert;

import java.io.IOException;
import java.util.Map;

@Configuration
@Profile("!importacao")
@SecurityScheme(name = "basic", type = SecuritySchemeType.HTTP, scheme = "basic")
class SegurancaWeb {
    @Bean
    PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder();
    }

    @Bean
    UserDetailsService usuarios(@Value("${APP_CONSULTA_PASSWORD:}") String consulta,
                                @Value("${APP_ADMIN_PASSWORD:}") String admin,
                                @Value("${APP_WALMIR_PASSWORD:}") String walmir,
                                PasswordEncoder encoder, ContasCadastradas cadastradas) {
        Assert.hasText(consulta, "Defina APP_CONSULTA_PASSWORD");
        Assert.hasText(admin, "Defina APP_ADMIN_PASSWORD");
        Assert.isTrue(!admin.equals(consulta), "Use senhas diferentes para consulta e administração");
        var usuarios = new InMemoryUserDetailsManager(
                User.withUsername("consulta").password(encoder.encode(consulta)).roles("CONSULTA").build(),
                User.withUsername("admin").password(encoder.encode(admin)).roles("CONSULTA", "ADMIN").build());
        if (!walmir.isBlank()) {
            usuarios.createUser(User.withUsername("walmir")
                    .password(encoder.encode(walmir)).roles("CONSULTA").build());
        }
        return nome -> usuarios.userExists(nome)
                ? usuarios.loadUserByUsername(nome)
                : cadastradas.carregar(nome);
    }

    @Bean
    SecurityFilterChain filtros(HttpSecurity http, MessageSource mensagens, ObjectMapper json) throws Exception {
        return http
                .authorizeHttpRequests(auth -> auth
                        .requestMatchers("/", "/index.html", "/app.css", "/app.js", "/favicon.ico", "/error",
                                "/swagger-ui.html", "/swagger-ui/**", "/v3/api-docs/**").permitAll()
                        .requestMatchers(HttpMethod.GET, "/api/csrf").permitAll()
                        .requestMatchers(HttpMethod.POST, "/api/cadastro").permitAll()
                        .requestMatchers(HttpMethod.GET, "/api/sessao", "/api/ataques", "/api/ataques/**",
                                "/api/relatorios/**").hasRole("CONSULTA")
                        .requestMatchers(HttpMethod.POST, "/api/relatorios").hasRole("CONSULTA")
                        .requestMatchers("/api/ataques", "/api/ataques/**").hasRole("ADMIN")
                        .anyRequest().denyAll())
                .sessionManagement(config -> config.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .requestCache(cache -> cache.disable())
                .httpBasic(basic -> basic.authenticationEntryPoint((req, res, ex) -> {
                    if (!"XMLHttpRequest".equals(req.getHeader("X-Requested-With"))) {
                        res.setHeader("WWW-Authenticate", "Basic realm=\"Cybersec\", charset=\"UTF-8\"");
                    }
                    responder(req, res, json, mensagens, HttpStatus.UNAUTHORIZED, "erro.autenticacao");
                }))
                .exceptionHandling(config -> config.accessDeniedHandler((req, res, ex) ->
                        responder(req, res, json, mensagens, HttpStatus.FORBIDDEN, "erro.acesso")))
                .csrf(csrf -> csrf
                        .csrfTokenRepository(CookieCsrfTokenRepository.withHttpOnlyFalse())
                        .csrfTokenRequestHandler(new CsrfTokenRequestAttributeHandler())
                        // HTTP Basic autentica cada requisição sem estabelecer uma sessão.
                        .sessionAuthenticationStrategy(new NullAuthenticatedSessionStrategy()))
                .headers(headers -> headers.contentTypeOptions(Customizer.withDefaults()))
                .build();
    }

    private void responder(HttpServletRequest req, HttpServletResponse res, ObjectMapper json,
                           MessageSource mensagens, HttpStatus status, String codigo) throws IOException {
        res.setStatus(status.value());
        res.setContentType("application/problem+json");
        json.writeValue(res.getOutputStream(), Map.of(
                "status", status.value(), "code", codigo,
                "detail", mensagens.getMessage(codigo, null, req.getLocale())));
    }
}
