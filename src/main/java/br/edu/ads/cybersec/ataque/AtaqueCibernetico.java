package br.edu.ads.cybersec.ataque;

import jakarta.persistence.*;
import org.hibernate.annotations.SQLRestriction;

import java.time.Instant;

@Entity
@Table(name = "ataques_ciberneticos")
@SQLRestriction("excluido_em is null")
public class AtaqueCibernetico {
    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Embedded
    private DadosAtaque dados;

    @Column(length = 64, updatable = false)
    private String hashOrigem;

    private Instant excluidoEm;

    @Version
    private long versao;

    protected AtaqueCibernetico() {}

    public AtaqueCibernetico(DadosAtaque dados) {
        this(dados, null);
    }

    public AtaqueCibernetico(DadosAtaque dados, String hashOrigem) {
        this.dados = dados;
        this.hashOrigem = hashOrigem;
    }

    public Long getId() { return id; }
    public DadosAtaque getDados() { return dados; }
    public String getHashOrigem() { return hashOrigem; }

    public void atualizar(DadosAtaque dados) {
        this.dados = dados;
    }

    public void excluir(Instant quando) {
        this.excluidoEm = quando;
    }
}
