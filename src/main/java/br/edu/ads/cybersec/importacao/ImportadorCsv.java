package br.edu.ads.cybersec.importacao;

import br.edu.ads.cybersec.ataque.AtaqueRepository;
import org.apache.commons.csv.CSVFormat;
import org.apache.commons.csv.CSVParser;
import org.apache.commons.csv.CSVPrinter;
import org.apache.commons.csv.DuplicateHeaderMode;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;

@Service
class ImportadorCsv {
    private static final Logger LOG = LoggerFactory.getLogger(ImportadorCsv.class);
    private static final CSVFormat FORMATO = CSVFormat.DEFAULT.builder()
            .setHeader().setSkipHeaderRecord(true).setDuplicateHeaderMode(DuplicateHeaderMode.DISALLOW)
            .get();
    private final ConversorCsv conversor;
    private final AtaqueRepository repository;

    ImportadorCsv(ConversorCsv conversor, AtaqueRepository repository) {
        this.conversor = conversor;
        this.repository = repository;
    }

    Resumo importar(Path arquivo, Path relatorio) throws IOException {
        if (arquivo.toAbsolutePath().normalize().equals(relatorio.toAbsolutePath().normalize())
                || Files.exists(relatorio) && Files.isSameFile(arquivo, relatorio)) {
            throw new IOException("O relatório deve ter um caminho diferente do CSV de origem");
        }
        long lidos = 0;
        long inseridos = 0;
        long rejeitados = 0;
        long duplicados = 0;
        try (var entrada = Files.newBufferedReader(arquivo);
             var erros = new CSVPrinter(Files.newBufferedWriter(relatorio),
                     CSVFormat.DEFAULT.builder().setHeader("registro", "campo", "motivo").get())) {
            try (var csv = abrir(entrada)) {
                if (!csv.getHeaderNames().equals(ConversorCsv.CABECALHO)) {
                    throw new IOException("Cabeçalho incompatível com o CSV de 25 colunas");
                }
                for (var registro : csv) {
                    lidos++;
                    var campos = registro.toList();
                    var falhas = conversor.validar(campos);
                    if (!falhas.isEmpty()) {
                        rejeitados++;
                        for (var falha : falhas) {
                            erros.printRecord(lidos, falha.campo(), falha.motivo());
                        }
                    } else if (repository.inserirImportado(conversor.converter(campos)) == 1) {
                        inseridos++;
                    } else {
                        duplicados++;
                    }
                }
            } catch (UncheckedIOException | IOException | IllegalArgumentException ex) {
                erros.printRecord(lidos + 1, "CSV", ex.getMessage());
                throw new IOException("Importação interrompida perto do registro " + (lidos + 1), ex);
            } catch (org.springframework.dao.DataAccessException ex) {
                erros.printRecord(lidos, "banco", "Falha de persistência, consulte o log");
                throw ex;
            } finally {
                LOG.info("Importação: lidos={}, inseridos={}, rejeitados={}, duplicados={}",
                        lidos, inseridos, rejeitados, duplicados);
            }
        }
        return new Resumo(lidos, inseridos, rejeitados, duplicados);
    }

    private CSVParser abrir(BufferedReader entrada) throws IOException {
        entrada.mark(1);
        if (entrada.read() != '\uFEFF') {
            entrada.reset();
        }
        return FORMATO.parse(entrada);
    }

    record Resumo(long lidos, long inseridos, long rejeitados, long duplicados) {}
}
