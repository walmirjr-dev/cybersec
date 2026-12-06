package br.edu.ads.cybersec.importacao;

import java.util.List;

interface ValidadorRegistro {
    List<Falha> validar(List<String> campos);

    record Falha(String campo, String motivo) {}
}
