package br.edu.ads.cybersec.importacao;

import br.edu.ads.cybersec.ataque.AtaqueCibernetico;
import br.edu.ads.cybersec.ataque.AtaqueRepository;
import jakarta.validation.Validation;
import org.apache.commons.csv.CSVFormat;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashSet;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

class ImportadorCsvTest {
    @TempDir
    Path pasta;

    @Test
    void preservaCamposCsvEContaRejeicaoEDuplicidade() throws Exception {
        var entrada = pasta.resolve("entrada.csv");
        var relatorio = pasta.resolve("erros.csv");
        var validos = new String[]{
                "2023-05-30 06:33:58", "192.0.2.1", "192.0.2.2", "42", "80", "TCP", "503",
                "Data", "HTTP", "exemplo, com \"aspas\"\ne quebra de linha", "", "60.25", "",
                "DDoS", "assinatura", "Logged", "Medium", "Usuário", "Dispositivo",
                "Segmento", "São Paulo, SP", "", "", "", "Server"
        };
        var invalidos = validos.clone();
        invalidos[0] = "2023-02-30 00:00:00";
        invalidos[3] = "65536";
        try (var printer = CSVFormat.DEFAULT.print(entrada, java.nio.charset.StandardCharsets.UTF_8)) {
            printer.printRecord(ConversorCsv.CABECALHO);
            printer.printRecord((Object[]) validos);
            printer.printRecord((Object[]) invalidos);
            printer.printRecord((Object[]) validos);
            printer.printRecord("linha curta");
        }
        var hashes = new HashSet<String>();
        var banco = mock(AtaqueRepository.class);
        when(banco.inserirImportado(any())).thenAnswer(invocacao -> {
            AtaqueCibernetico ataque = invocacao.getArgument(0);
            assertThat(ataque.getDados().payload()).isEqualTo(validos[9]);
            assertThat(ataque.getDados().geolocalizacao()).isEqualTo("São Paulo, SP");
            assertThat(ataque.getDados().indicadoresMalware()).isNull();
            return hashes.add(ataque.getHashOrigem()) ? 1 : 0;
        });
        try (var factory = Validation.buildDefaultValidatorFactory()) {
            var importador = new ImportadorCsv(new ConversorCsv(factory.getValidator()), banco);
            assertThat(importador.importar(entrada, relatorio))
                    .isEqualTo(new ImportadorCsv.Resumo(4, 1, 2, 1));
            assertThat(importador.importar(entrada, relatorio))
                    .isEqualTo(new ImportadorCsv.Resumo(4, 0, 2, 2));
        }
        assertThat(Files.readAllLines(relatorio)).hasSize(4).contains("registro,campo,motivo");
        assertThat(Files.readString(relatorio)).contains("2,Timestamp,", "2,Source Port,", "4,registro,");
    }

    @Test
    void recusaCabecalhoIncorretoSemPersistir() throws Exception {
        var entrada = pasta.resolve("entrada.csv");
        var relatorio = pasta.resolve("erros.csv");
        Files.write(entrada, List.of("outro,cabecalho", "a,b"));
        var banco = mock(AtaqueRepository.class);
        try (var factory = Validation.buildDefaultValidatorFactory()) {
            var importador = new ImportadorCsv(new ConversorCsv(factory.getValidator()), banco);
            assertThatThrownBy(() -> importador.importar(entrada, relatorio))
                    .isInstanceOf(java.io.IOException.class)
                    .hasRootCauseMessage("Cabeçalho incompatível com o CSV de 25 colunas");
        }
        verifyNoInteractions(banco);
    }
}
