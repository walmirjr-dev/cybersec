package br.edu.ads.cybersec.web;

import br.edu.ads.cybersec.ataque.FiltroAtaque;
import br.edu.ads.cybersec.ataque.RelatorioAnalitico;
import io.swagger.v3.oas.annotations.security.SecurityRequirement;
import org.springdoc.core.annotations.ParameterObject;
import org.springframework.context.annotation.Profile;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.net.URI;
import java.security.Principal;
import java.util.UUID;

@Profile("!importacao")
@RestController
@RequestMapping("/api/relatorios")
@SecurityRequirement(name = "basic")
class RelatoriosController {
    private final RelatorioService relatorios;

    RelatoriosController(RelatorioService relatorios) {
        this.relatorios = relatorios;
    }

    @PostMapping
    ResponseEntity<RelatorioService.Status> iniciar(@ParameterObject @ModelAttribute FiltroAtaque filtro,
                                                    Principal usuario) {
        var id = relatorios.iniciar(usuario.getName(), filtro);
        return ResponseEntity.accepted().location(URI.create("/api/relatorios/" + id))
                .body(relatorios.consultar(id, usuario.getName()));
    }

    @GetMapping("/{id}")
    RelatorioService.Status consultar(@PathVariable UUID id, Principal usuario) {
        return relatorios.consultar(id, usuario.getName());
    }

    @GetMapping("/{id}/resultado")
    RelatorioAnalitico resultado(@PathVariable UUID id, Principal usuario) {
        return relatorios.resultado(id, usuario.getName());
    }
}
