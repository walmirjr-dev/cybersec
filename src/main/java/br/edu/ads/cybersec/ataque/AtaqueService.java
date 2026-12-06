package br.edu.ads.cybersec.ataque;

import jakarta.persistence.EntityManager;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Sort;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

import java.time.Instant;
import java.util.List;

import static org.springframework.http.HttpStatus.BAD_REQUEST;
import static org.springframework.http.HttpStatus.NOT_FOUND;

@Service
@Transactional(readOnly = true)
public class AtaqueService {
    private final AtaqueRepository repository;
    private final EntityManager em;

    AtaqueService(AtaqueRepository repository, EntityManager em) {
        this.repository = repository;
        this.em = em;
    }

    public Pagina listar(FiltroAtaque filtro, int pagina, int tamanho) {
        if (pagina < 0 || tamanho < 1 || tamanho > 100 || (long) pagina * tamanho > Integer.MAX_VALUE) {
            throw new ResponseStatusException(BAD_REQUEST, "erro.paginacao");
        }
        var resultado = repository.findAll(filtro.especificacao(),
                PageRequest.of(pagina, tamanho, Sort.by(Sort.Direction.DESC, "dados.dataHora", "id")));
        return new Pagina(resultado.map(Ataque::de).getContent(), pagina, tamanho,
                resultado.getTotalElements(), resultado.getTotalPages());
    }

    public Ataque consultar(long id) {
        return Ataque.de(buscar(id));
    }

    @Transactional
    public Ataque criar(DadosAtaque dados) {
        return Ataque.de(repository.save(new AtaqueCibernetico(dados)));
    }

    @Transactional
    public Ataque atualizar(long id, DadosAtaque dados) {
        var ataque = buscar(id);
        ataque.atualizar(dados);
        return Ataque.de(ataque);
    }

    @Transactional
    public void excluir(long id) {
        buscar(id).excluir(Instant.now());
    }

    public List<Estatistica> estatisticas(FiltroAtaque filtro) {
        var cb = em.getCriteriaBuilder();
        var consulta = cb.createQuery(Estatistica.class);
        var raiz = consulta.from(AtaqueCibernetico.class);
        var tipo = raiz.get("dados").<String>get("tipoAtaque");
        consulta.select(cb.construct(Estatistica.class, tipo, cb.count(raiz)))
                .where(filtro.especificacao().toPredicate(raiz, consulta, cb))
                .groupBy(tipo).orderBy(cb.asc(tipo));
        return em.createQuery(consulta).getResultList();
    }

    public RelatorioAnalitico relatorio(FiltroAtaque filtro) {
        var cb = em.getCriteriaBuilder();
        var consulta = cb.createQuery(RelatorioAnalitico.Grupo.class);
        var raiz = consulta.from(AtaqueCibernetico.class);
        var dados = raiz.get("dados");
        var tipo = dados.<String>get("tipoAtaque");
        var severidade = dados.<String>get("severidade");
        var acao = dados.<String>get("acaoTomada");
        consulta.select(cb.construct(RelatorioAnalitico.Grupo.class, tipo, severidade, acao, cb.count(raiz)))
                .where(filtro.especificacao().toPredicate(raiz, consulta, cb))
                .groupBy(tipo, severidade, acao)
                .orderBy(cb.asc(tipo), cb.asc(severidade), cb.asc(acao));
        return RelatorioAnalitico.resumir(filtro, em.createQuery(consulta).getResultList());
    }

    private AtaqueCibernetico buscar(long id) {
        return repository.findById(id)
                .orElseThrow(() -> new ResponseStatusException(NOT_FOUND, "erro.ataque"));
    }

    public record Ataque(long id, DadosAtaque dados) {
        static Ataque de(AtaqueCibernetico entidade) {
            return new Ataque(entidade.getId(), entidade.getDados());
        }
    }

    public record Pagina(List<Ataque> itens, int pagina, int tamanho, long total, int paginas) {}

    public record Estatistica(String tipo, long quantidade) {}
}
