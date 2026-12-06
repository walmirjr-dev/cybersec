package br.edu.ads.cybersec.importacao;

import java.util.ArrayList;
import java.util.List;

abstract class ValidadorTabular implements ValidadorRegistro {
    private final List<String> cabecalho;

    protected ValidadorTabular(List<String> cabecalho) {
        this.cabecalho = cabecalho;
    }

    @Override
    public final List<Falha> validar(List<String> campos) {
        if (campos.size() != cabecalho.size()) {
            return List.of(new Falha("registro", "Esperados " + cabecalho.size() +
                    " campos, recebidos " + campos.size()));
        }
        var falhas = new ArrayList<Falha>();
        for (int i = 0; i < campos.size(); i++) {
            if (campos.get(i).indexOf(0) >= 0) {
                falhas.add(new Falha(cabecalho.get(i), "Caractere NUL"));
            }
        }
        validarCampos(campos, falhas);
        return falhas;
    }

    protected abstract void validarCampos(List<String> campos, List<Falha> falhas);
}
