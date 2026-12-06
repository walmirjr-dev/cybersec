package br.edu.ads.cybersec.ataque;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.JpaSpecificationExecutor;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.transaction.annotation.Transactional;

public interface AtaqueRepository extends JpaRepository<AtaqueCibernetico, Long>,
        JpaSpecificationExecutor<AtaqueCibernetico> {

    @Transactional
    @Modifying
    @Query(value = """
            insert into ataques_ciberneticos (
                data_hora,
                ip_origem,
                ip_destino,
                porta_origem,
                porta_destino,
                protocolo,
                tamanho_pacote,
                tipo_pacote,
                tipo_trafego,
                payload,
                indicadores_malware,
                pontuacao_anomalia,
                alertas,
                tipo_ataque,
                assinatura_ataque,
                acao_tomada,
                severidade,
                informacoes_usuario,
                informacoes_dispositivo,
                segmento_rede,
                geolocalizacao,
                informacoes_proxy,
                logs_firewall,
                alertas_ids_ips,
                origem_log,
                hash_origem
            ) values (
                :#{#ataque.getDados().dataHora()},
                :#{#ataque.getDados().ipOrigem()},
                :#{#ataque.getDados().ipDestino()},
                :#{#ataque.getDados().portaOrigem()},
                :#{#ataque.getDados().portaDestino()},
                :#{#ataque.getDados().protocolo()},
                :#{#ataque.getDados().tamanhoPacote()},
                :#{#ataque.getDados().tipoPacote()},
                :#{#ataque.getDados().tipoTrafego()},
                :#{#ataque.getDados().payload()},
                :#{#ataque.getDados().indicadoresMalware()},
                :#{#ataque.getDados().pontuacaoAnomalia()},
                :#{#ataque.getDados().alertas()},
                :#{#ataque.getDados().tipoAtaque()},
                :#{#ataque.getDados().assinaturaAtaque()},
                :#{#ataque.getDados().acaoTomada()},
                :#{#ataque.getDados().severidade()},
                :#{#ataque.getDados().informacoesUsuario()},
                :#{#ataque.getDados().informacoesDispositivo()},
                :#{#ataque.getDados().segmentoRede()},
                :#{#ataque.getDados().geolocalizacao()},
                :#{#ataque.getDados().informacoesProxy()},
                :#{#ataque.getDados().logsFirewall()},
                :#{#ataque.getDados().alertasIdsIps()},
                :#{#ataque.getDados().origemLog()},
                :#{#ataque.getHashOrigem()}
            )
            on conflict on constraint uq_ataques_hash_origem do nothing
            """, nativeQuery = true)
    int inserirImportado(@Param("ataque") AtaqueCibernetico ataque);
}
