package br.edu.ads.cybersec.ataque;

import jakarta.persistence.criteria.Predicate;
import org.springframework.data.jpa.domain.Specification;
import org.springframework.format.annotation.DateTimeFormat;
import org.springframework.web.server.ResponseStatusException;

import java.time.LocalDateTime;
import java.util.ArrayList;

import static org.springframework.http.HttpStatus.BAD_REQUEST;

public record FiltroAtaque(String tipo, String severidade, String protocolo,
                           @DateTimeFormat(iso = DateTimeFormat.ISO.DATE_TIME) LocalDateTime inicio,
                           @DateTimeFormat(iso = DateTimeFormat.ISO.DATE_TIME) LocalDateTime fim) {
    public void validarPeriodo() {
        if (inicio != null && fim != null && !inicio.isBefore(fim)) {
            throw new ResponseStatusException(BAD_REQUEST, "erro.periodo");
        }
    }

    Specification<AtaqueCibernetico> especificacao() {
        validarPeriodo();
        return (raiz, consulta, cb) -> {
            var condicoes = new ArrayList<Predicate>();
            var dados = raiz.get("dados");
            if (tipo != null && !tipo.isBlank()) {
                condicoes.add(cb.equal(dados.get("tipoAtaque"), tipo.strip()));
            }
            if (severidade != null && !severidade.isBlank()) {
                condicoes.add(cb.equal(dados.get("severidade"), severidade.strip()));
            }
            if (protocolo != null && !protocolo.isBlank()) {
                condicoes.add(cb.equal(dados.get("protocolo"), protocolo.strip()));
            }
            if (inicio != null) {
                condicoes.add(cb.greaterThanOrEqualTo(dados.get("dataHora"), inicio));
            }
            if (fim != null) {
                condicoes.add(cb.lessThan(dados.get("dataHora"), fim));
            }
            return cb.and(condicoes.toArray(Predicate[]::new));
        };
    }
}
