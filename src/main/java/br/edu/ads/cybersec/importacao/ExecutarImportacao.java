package br.edu.ads.cybersec.importacao;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Component;

import java.nio.file.Path;

@Profile("importacao")
@Component
class ExecutarImportacao implements ApplicationRunner {
    private final ImportadorCsv importador;
    private final Path arquivo;
    private final Path erros;

    ExecutarImportacao(ImportadorCsv importador, @Value("${app.importacao.arquivo}") String arquivo,
                       @Value("${app.importacao.erros}") String erros) {
        this.importador = importador;
        this.arquivo = Path.of(arquivo);
        this.erros = Path.of(erros);
    }

    @Override
    public void run(ApplicationArguments args) throws Exception {
        importador.importar(arquivo, erros);
    }
}
