package br.edu.ads.cybersec.ataque;

import jakarta.persistence.Column;
import jakarta.persistence.Embeddable;
import jakarta.validation.constraints.*;

import java.math.BigDecimal;
import java.time.LocalDateTime;

@Embeddable
public record DadosAtaque(
        @Column(name = "data_hora", nullable = false)
        @NotNull LocalDateTime dataHora,
        @Column(name = "ip_origem", columnDefinition = "text", nullable = false)
        @NotBlank String ipOrigem,
        @Column(name = "ip_destino", columnDefinition = "text", nullable = false)
        @NotBlank String ipDestino,
        @Column(name = "porta_origem", nullable = false)
        @NotNull @Min(0) @Max(65535) Integer portaOrigem,
        @Column(name = "porta_destino", nullable = false)
        @NotNull @Min(0) @Max(65535) Integer portaDestino,
        @Column(name = "protocolo", columnDefinition = "text", nullable = false)
        @NotBlank String protocolo,
        @Column(name = "tamanho_pacote", nullable = false)
        @NotNull @Positive Integer tamanhoPacote,
        @Column(name = "tipo_pacote", columnDefinition = "text", nullable = false)
        @NotBlank String tipoPacote,
        @Column(name = "tipo_trafego", columnDefinition = "text", nullable = false)
        @NotBlank String tipoTrafego,
        @Column(name = "payload", columnDefinition = "text", nullable = false)
        @NotBlank String payload,
        @Column(name = "indicadores_malware", columnDefinition = "text")
        String indicadoresMalware,
        @Column(name = "pontuacao_anomalia", nullable = false)
        @NotNull @DecimalMin("0") @DecimalMax("100") BigDecimal pontuacaoAnomalia,
        @Column(name = "alertas", columnDefinition = "text")
        String alertas,
        @Column(name = "tipo_ataque", columnDefinition = "text", nullable = false)
        @NotBlank String tipoAtaque,
        @Column(name = "assinatura_ataque", columnDefinition = "text", nullable = false)
        @NotBlank String assinaturaAtaque,
        @Column(name = "acao_tomada", columnDefinition = "text", nullable = false)
        @NotBlank String acaoTomada,
        @Column(name = "severidade", columnDefinition = "text", nullable = false)
        @NotBlank String severidade,
        @Column(name = "informacoes_usuario", columnDefinition = "text", nullable = false)
        @NotBlank String informacoesUsuario,
        @Column(name = "informacoes_dispositivo", columnDefinition = "text", nullable = false)
        @NotBlank String informacoesDispositivo,
        @Column(name = "segmento_rede", columnDefinition = "text", nullable = false)
        @NotBlank String segmentoRede,
        @Column(name = "geolocalizacao", columnDefinition = "text", nullable = false)
        @NotBlank String geolocalizacao,
        @Column(name = "informacoes_proxy", columnDefinition = "text")
        String informacoesProxy,
        @Column(name = "logs_firewall", columnDefinition = "text")
        String logsFirewall,
        @Column(name = "alertas_ids_ips", columnDefinition = "text")
        String alertasIdsIps,
        @Column(name = "origem_log", columnDefinition = "text", nullable = false)
        @NotBlank String origemLog
) {}
