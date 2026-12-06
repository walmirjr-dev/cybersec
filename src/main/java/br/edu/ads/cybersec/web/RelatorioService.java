package br.edu.ads.cybersec.web;

import br.edu.ads.cybersec.ataque.AtaqueService;
import br.edu.ads.cybersec.ataque.FiltroAtaque;
import br.edu.ads.cybersec.ataque.RelatorioAnalitico;
import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import jakarta.annotation.PreDestroy;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;

import java.time.Duration;
import java.time.Instant;
import java.util.UUID;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;

import static org.springframework.http.HttpStatus.*;

@Service
@Profile("!importacao")
class RelatorioService {
    private static final Logger LOG = LoggerFactory.getLogger(RelatorioService.class);
    private final AtaqueService ataques;
    private final Cache<UUID, Tarefa> tarefas = Caffeine.newBuilder()
            .maximumSize(256).expireAfterWrite(Duration.ofHours(1)).build();
    private final ThreadPoolExecutor executor = new ThreadPoolExecutor(2, 2, 0, TimeUnit.SECONDS,
            new ArrayBlockingQueue<>(32), Thread.ofPlatform().name("relatorio-", 1).factory());

    RelatorioService(AtaqueService ataques) {
        this.ataques = ataques;
    }

    UUID iniciar(String usuario, FiltroAtaque filtro) {
        filtro.validarPeriodo();
        UUID id = UUID.randomUUID();
        try {
            var futuro = CompletableFuture.supplyAsync(() -> ataques.relatorio(filtro), executor);
            futuro.whenComplete((resultado, erro) -> {
                if (erro != null) {
                    LOG.error("Falha ao gerar relatório {}", id, erro);
                }
            });
            tarefas.put(id, new Tarefa(usuario, Instant.now(), futuro));
            return id;
        } catch (RejectedExecutionException ex) {
            throw new ResponseStatusException(SERVICE_UNAVAILABLE, "erro.fila", ex);
        }
    }

    Status consultar(UUID id, String usuario) {
        var tarefa = buscar(id, usuario);
        String estado = tarefa.futuro().isCompletedExceptionally() ? "FALHOU"
                : tarefa.futuro().isDone() ? "CONCLUIDO" : "PENDENTE";
        return new Status(id, estado, tarefa.solicitadoEm(),
                estado.equals("CONCLUIDO") ? "/api/relatorios/" + id + "/resultado" : null);
    }

    RelatorioAnalitico resultado(UUID id, String usuario) {
        var futuro = buscar(id, usuario).futuro();
        if (!futuro.isDone()) {
            throw new ResponseStatusException(CONFLICT, "erro.relatorio.pendente");
        }
        if (futuro.isCompletedExceptionally()) {
            throw new ResponseStatusException(INTERNAL_SERVER_ERROR, "erro.relatorio.falha");
        }
        return futuro.join();
    }

    private Tarefa buscar(UUID id, String usuario) {
        var tarefa = tarefas.getIfPresent(id);
        if (tarefa == null || !tarefa.usuario().equals(usuario)) {
            throw new ResponseStatusException(NOT_FOUND, "erro.relatorio");
        }
        return tarefa;
    }

    @PreDestroy
    void encerrar() {
        executor.shutdownNow();
    }

    private record Tarefa(String usuario, Instant solicitadoEm,
                          CompletableFuture<RelatorioAnalitico> futuro) {}

    record Status(UUID id, String estado, Instant solicitadoEm, String resultado) {}
}
