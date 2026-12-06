package br.edu.ads.cybersec.web;

import br.edu.ads.cybersec.ataque.AtaqueService;
import br.edu.ads.cybersec.ataque.DadosAtaque;
import br.edu.ads.cybersec.ataque.FiltroAtaque;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.security.SecurityRequirement;
import jakarta.validation.Valid;
import org.springdoc.core.annotations.ParameterObject;
import org.springframework.context.annotation.Profile;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.net.URI;
import java.util.List;

@Profile("!importacao")
@RestController
@RequestMapping("/api/ataques")
@SecurityRequirement(name = "basic")
class AtaquesController {
    private final AtaqueService service;

    AtaquesController(AtaqueService service) {
        this.service = service;
    }

    @GetMapping
    @Operation(summary = "Lista ataques ativos com filtros combináveis")
    AtaqueService.Pagina listar(@ParameterObject @ModelAttribute FiltroAtaque filtro,
                                @RequestParam(defaultValue = "0") int pagina,
                                @RequestParam(defaultValue = "20") int tamanho) {
        return service.listar(filtro, pagina, tamanho);
    }

    @GetMapping("/{id}")
    AtaqueService.Ataque consultar(@PathVariable long id) {
        return service.consultar(id);
    }

    @GetMapping("/estatisticas")
    List<AtaqueService.Estatistica> estatisticas(@ParameterObject @ModelAttribute FiltroAtaque filtro) {
        return service.estatisticas(filtro);
    }

    @PostMapping
    ResponseEntity<AtaqueService.Ataque> criar(@Valid @RequestBody DadosAtaque dados) {
        var ataque = service.criar(dados);
        return ResponseEntity.created(URI.create("/api/ataques/" + ataque.id())).body(ataque);
    }

    @PutMapping("/{id}")
    AtaqueService.Ataque atualizar(@PathVariable long id, @Valid @RequestBody DadosAtaque dados) {
        return service.atualizar(id, dados);
    }

    @DeleteMapping("/{id}")
    ResponseEntity<Void> excluir(@PathVariable long id) {
        service.excluir(id);
        return ResponseEntity.noContent().build();
    }
}
