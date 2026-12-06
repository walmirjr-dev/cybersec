package br.edu.ads.cybersec.importacao;

import br.edu.ads.cybersec.ataque.AtaqueCibernetico;
import br.edu.ads.cybersec.ataque.DadosAtaque;
import jakarta.validation.Validator;
import org.springframework.stereotype.Component;

import java.math.BigDecimal;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.time.format.ResolverStyle;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.function.Function;
import java.util.stream.Collectors;
import java.util.stream.IntStream;

@Component
class ConversorCsv extends ValidadorTabular {
    static final List<String> CABECALHO = List.of(
            "Timestamp",
            "Source IP Address",
            "Destination IP Address",
            "Source Port",
            "Destination Port",
            "Protocol",
            "Packet Length",
            "Packet Type",
            "Traffic Type",
            "Payload Data",
            "Malware Indicators",
            "Anomaly Scores",
            "Alerts/Warnings",
            "Attack Type",
            "Attack Signature",
            "Action Taken",
            "Severity Level",
            "User Information",
            "Device Information",
            "Network Segment",
            "Geo-location Data",
            "Proxy Information",
            "Firewall Logs",
            "IDS/IPS Alerts",
            "Log Source");
    private static final List<String> PROPRIEDADES = List.of(
            "dataHora",
            "ipOrigem",
            "ipDestino",
            "portaOrigem",
            "portaDestino",
            "protocolo",
            "tamanhoPacote",
            "tipoPacote",
            "tipoTrafego",
            "payload",
            "indicadoresMalware",
            "pontuacaoAnomalia",
            "alertas",
            "tipoAtaque",
            "assinaturaAtaque",
            "acaoTomada",
            "severidade",
            "informacoesUsuario",
            "informacoesDispositivo",
            "segmentoRede",
            "geolocalizacao",
            "informacoesProxy",
            "logsFirewall",
            "alertasIdsIps",
            "origemLog");
    private static final Map<String, String> NOMES_CSV = IntStream.range(0, CABECALHO.size())
            .boxed().collect(Collectors.toUnmodifiableMap(PROPRIEDADES::get, CABECALHO::get));
    private static final DateTimeFormatter DATA = DateTimeFormatter.ofPattern("uuuu-MM-dd HH:mm:ss")
            .withResolverStyle(ResolverStyle.STRICT);
    private final Validator validator;

    ConversorCsv(Validator validator) {
        super(CABECALHO);
        this.validator = validator;
    }

    @Override
    protected void validarCampos(List<String> campos, List<Falha> falhas) {
        var dados = converterDados(campos, falhas);
        validator.validate(dados).stream()
                .filter(violacao -> falhas.stream().noneMatch(falha ->
                        falha.campo().equals(NOMES_CSV.get(violacao.getPropertyPath().toString()))))
                .map(violacao -> new Falha(NOMES_CSV.get(violacao.getPropertyPath().toString()), violacao.getMessage()))
                .forEachOrdered(falhas::add);
    }

    AtaqueCibernetico converter(List<String> campos) {
        return new AtaqueCibernetico(converterDados(campos, new java.util.ArrayList<>()), hash(campos));
    }

    private DadosAtaque converterDados(List<String> campos, List<Falha> falhas) {
        return new DadosAtaque(
                ler(campos, 0, falhas, valor -> LocalDateTime.parse(valor, DATA)),
                campos.get(1),
                campos.get(2),
                ler(campos, 3, falhas, Integer::valueOf),
                ler(campos, 4, falhas, Integer::valueOf),
                campos.get(5),
                ler(campos, 6, falhas, Integer::valueOf),
                campos.get(7),
                campos.get(8),
                campos.get(9),
                opcional(campos.get(10)),
                ler(campos, 11, falhas, BigDecimal::new),
                opcional(campos.get(12)),
                campos.get(13),
                campos.get(14),
                campos.get(15),
                campos.get(16),
                campos.get(17),
                campos.get(18),
                campos.get(19),
                campos.get(20),
                opcional(campos.get(21)),
                opcional(campos.get(22)),
                opcional(campos.get(23)),
                campos.get(24));
    }

    private static <T> T ler(List<String> campos, int indice, List<Falha> falhas, Function<String, T> parser) {
        try {
            return parser.apply(campos.get(indice));
        } catch (IllegalArgumentException | java.time.DateTimeException ex) {
            falhas.add(new Falha(CABECALHO.get(indice), "Valor ausente ou formato inválido"));
            return null;
        }
    }

    private static String opcional(String valor) {
        return valor.isEmpty() ? null : valor;
    }

    private static String hash(List<String> campos) {
        try {
            var digest = MessageDigest.getInstance("SHA-256");
            for (String campo : campos) {
                byte[] bytes = campo.getBytes(StandardCharsets.UTF_8);
                digest.update(ByteBuffer.allocate(Integer.BYTES).putInt(bytes.length).array());
                digest.update(bytes);
            }
            return HexFormat.of().formatHex(digest.digest());
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException(ex);
        }
    }
}
