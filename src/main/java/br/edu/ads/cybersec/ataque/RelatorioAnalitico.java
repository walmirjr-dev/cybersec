package br.edu.ads.cybersec.ataque;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.TreeMap;

public record RelatorioAnalitico(FiltroAtaque filtros, long total, long altaSeveridade,
                                 long altaSeveridadeIgnorada, List<TipoSeveridade> porTipoESeveridade,
                                 List<Acao> porAcao) {
    static RelatorioAnalitico resumir(FiltroAtaque filtros, List<Grupo> grupos) {
        var porTipo = new LinkedHashMap<String, LinkedHashMap<String, Long>>();
        var porAcao = new TreeMap<String, Acao>();
        long total = 0;
        long altaSeveridade = 0;
        long altaSeveridadeIgnorada = 0;

        for (var grupo : grupos) {
            long quantidade = grupo.quantidade();
            boolean alta = grupo.severidade().strip().equalsIgnoreCase("High");
            total += quantidade;
            if (alta) {
                altaSeveridade += quantidade;
                if (grupo.acao().strip().equalsIgnoreCase("Ignored")) {
                    altaSeveridadeIgnorada += quantidade;
                }
            }
            porTipo.computeIfAbsent(grupo.tipo(), tipo -> new LinkedHashMap<>())
                    .merge(grupo.severidade(), quantidade, Long::sum);
            var acao = new Acao(grupo.acao(), quantidade, alta ? quantidade : 0);
            porAcao.merge(grupo.acao(), acao, Acao::somar);
        }

        var faixas = new ArrayList<TipoSeveridade>();
        porTipo.forEach((tipo, severidades) -> severidades.forEach((severidade, quantidade) ->
                faixas.add(new TipoSeveridade(tipo, severidade, quantidade))));
        return new RelatorioAnalitico(filtros, total, altaSeveridade, altaSeveridadeIgnorada,
                List.copyOf(faixas), List.copyOf(porAcao.values()));
    }

    record Grupo(String tipo, String severidade, String acao, long quantidade) {}

    public record TipoSeveridade(String tipo, String severidade, long quantidade) {}

    public record Acao(String acao, long quantidade, long altaSeveridade) {
        private Acao somar(Acao outra) {
            return new Acao(acao, quantidade + outra.quantidade, altaSeveridade + outra.altaSeveridade);
        }
    }
}
