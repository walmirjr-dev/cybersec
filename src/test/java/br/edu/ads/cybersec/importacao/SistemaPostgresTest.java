package br.edu.ads.cybersec.importacao;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import jakarta.servlet.http.Cookie;
import org.apache.commons.csv.CSVFormat;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;

import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.Locale;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@SpringBootTest(properties = {
        "APP_CONSULTA_PASSWORD=senha-consulta-teste", "APP_ADMIN_PASSWORD=senha-admin-teste"
})
@AutoConfigureMockMvc
@EnabledIfEnvironmentVariable(named = "RUN_POSTGRES_IT", matches = "true")
class SistemaPostgresTest {
    @TempDir
    Path pasta;

    @Autowired MockMvc mvc;
    @Autowired ObjectMapper json;
    @Autowired JdbcClient jdbc;
    @Autowired ImportadorCsv importador;

    @Test
    void importaConsultaEditaExcluiEReimportaPeloMesmoBanco() throws Exception {
        var arquivo = pasta.resolve("teste.csv");
        var erros = pasta.resolve("erros.csv");
        String tipo = "JUnit-" + UUID.randomUUID();
        try (var csv = CSVFormat.DEFAULT.print(arquivo, StandardCharsets.UTF_8)) {
            csv.printRecord(ConversorCsv.CABECALHO);
            csv.printRecord("2023-01-02 03:04:05", "192.0.2.10", "192.0.2.11", 1000, 80, "TCP", 200,
                    "Data", "HTTP", "Dado, com vírgula", "", "10.15", "", tipo, "assinatura",
                    "Logged", "Low", "Usuário de teste", "Notebook", "A", "São Paulo, SP", "", "", "", "Server");
        }
        assertThat(importador.importar(arquivo, erros)).isEqualTo(new ImportadorCsv.Resumo(1, 1, 0, 0));
        long id = jdbc.sql("select id from ataques_ciberneticos where tipo_ataque = :tipo")
                .param("tipo", tipo).query(Long.class).single();
        try {
            exercitarApi(id, tipo);
            assertThat(importador.importar(arquivo, erros)).isEqualTo(new ImportadorCsv.Resumo(1, 0, 0, 1));
            assertThat(jdbc.sql("select count(*) from ataques_ciberneticos where id = :id " +
                            "and excluido_em is not null and hash_origem is not null")
                    .param("id", id).query(Long.class).single()).isEqualTo(1L);
        } finally {
            jdbc.sql("delete from ataques_ciberneticos where id = :id").param("id", id).update();
        }
    }

    @Test
    void cadastraContaDeConsultaComCsrfESenhaProtegida() throws Exception {
        String usuario = "teste-" + UUID.randomUUID().toString().substring(0, 12);
        String senha = "senha-cadastro-teste";
        var resposta = mvc.perform(get("/api/csrf")).andExpect(status().isNoContent()).andReturn();
        Cookie csrf = resposta.getResponse().getCookie("XSRF-TOKEN");
        assertThat(csrf).isNotNull();

        var dados = json.createObjectNode().put("usuario", usuario.toUpperCase(Locale.ROOT))
                .put("senha", senha).put("admin", true);
        mvc.perform(post("/api/cadastro").contentType("application/json").content(dados.toString()))
                .andExpect(status().isForbidden());

        try {
            mvc.perform(cadastrar(dados.deepCopy().put("senha", "curta"), csrf))
                    .andExpect(status().isBadRequest()).andExpect(jsonPath("$.campos[0].campo").value("senha"));
            mvc.perform(cadastrar(dados.deepCopy().put("senha", "ç".repeat(37)), csrf))
                    .andExpect(status().isBadRequest()).andExpect(jsonPath("$.code").value("cadastro.senha"));
            mvc.perform(cadastrar(dados.deepCopy().put("usuario", "WaLmIr"), csrf))
                    .andExpect(status().isConflict());
            mvc.perform(cadastrar(dados, csrf)).andExpect(status().isCreated())
                    .andExpect(jsonPath("$.usuario").value(usuario)).andExpect(jsonPath("$.senha").doesNotExist());
            mvc.perform(cadastrar(dados.deepCopy().put("usuario", usuario), csrf))
                    .andExpect(status().isConflict());
            String hash = jdbc.sql("select senha_hash from usuarios where usuario = :usuario")
                    .param("usuario", usuario).query(String.class).single();
            assertThat(hash).startsWith("$2").hasSize(60).doesNotContain(senha);

            mvc.perform(autenticar(get("/api/sessao"), usuario, "senha-incorreta"))
                    .andExpect(status().isUnauthorized());
            mvc.perform(autenticar(get("/api/sessao"), usuario.toUpperCase(Locale.ROOT), senha))
                    .andExpect(status().isOk()).andExpect(jsonPath("$.usuario").value(usuario))
                    .andExpect(jsonPath("$.admin").value(false));
            mvc.perform(autenticar(get("/api/ataques"), usuario, senha)).andExpect(status().isOk());
            mvc.perform(autenticar(delete("/api/ataques/1").cookie(csrf)
                    .header("X-XSRF-TOKEN", csrf.getValue()), usuario, senha)).andExpect(status().isForbidden());
        } finally {
            jdbc.sql("delete from usuarios where usuario = :usuario").param("usuario", usuario).update();
        }
    }

    private MockHttpServletRequestBuilder cadastrar(ObjectNode dados, Cookie csrf) {
        return post("/api/cadastro").contentType("application/json").content(dados.toString())
                .cookie(csrf).header("X-XSRF-TOKEN", csrf.getValue());
    }

    private void exercitarApi(long id, String tipo) throws Exception {
        mvc.perform(get("/")).andExpect(status().isOk());
        mvc.perform(get("/favicon.ico")).andExpect(status().isNotFound())
                .andExpect(header().doesNotExist("WWW-Authenticate"));
        mvc.perform(get("/v3/api-docs")).andExpect(status().isOk())
                .andExpect(jsonPath("$.components.securitySchemes.basic.scheme").value("basic"));
        mvc.perform(get("/api/ataques").locale(Locale.ENGLISH))
                .andExpect(status().isUnauthorized())
                .andExpect(header().exists("WWW-Authenticate"))
                .andExpect(jsonPath("$.detail").value("Provide valid credentials."));
        mvc.perform(get("/api/sessao").locale(Locale.ENGLISH)
                        .header("Authorization", "Basic Y29uc3VsdGE6aW52YWxpZA==")
                        .header("X-Requested-With", "XMLHttpRequest"))
                .andExpect(status().isUnauthorized())
                .andExpect(header().doesNotExist("WWW-Authenticate"))
                .andExpect(jsonPath("$.detail").value("Provide valid credentials."));

        Cookie consulta = sessao("consulta", false);
        Cookie admin = sessao("admin", true);
        var lista = mvc.perform(autenticar(get("/api/ataques").param("tipo", tipo).param("severidade", "Low")
                        .param("protocolo", "TCP").param("inicio", "2023-01-02T00:00:00")
                        .param("fim", "2023-01-03T00:00:00").param("tamanho", "1").cookie(consulta), "consulta"))
                .andExpect(status().isOk()).andExpect(jsonPath("$.total").value(1))
                .andExpect(header().doesNotExist("Set-Cookie"))
                .andExpect(jsonPath("$.itens[0].dados.payload").value("Dado, com vírgula"))
                .andReturn();
        mvc.perform(autenticar(get("/api/ataques").param("tipo", tipo).param("pagina", "1")
                        .param("tamanho", "1"), "consulta"))
                .andExpect(status().isOk()).andExpect(jsonPath("$.itens").isEmpty());
        mvc.perform(autenticar(get("/api/ataques/estatisticas").param("tipo", tipo), "consulta"))
                .andExpect(status().isOk()).andExpect(jsonPath("$[0].quantidade").value(1));
        mvc.perform(autenticar(get("/api/ataques").param("inicio", "2023-01-04T00:00:00")
                        .param("fim", "2023-01-03T00:00:00"), "consulta"))
                .andExpect(status().isBadRequest()).andExpect(jsonPath("$.code").value("erro.periodo"));

        String caminho = "/api/ataques/" + id;
        mvc.perform(autenticar(delete(caminho), "admin")).andExpect(status().isForbidden());
        mvc.perform(escrever(delete(caminho), "consulta", consulta)).andExpect(status().isForbidden());
        mvc.perform(escrever(post("/api/ataques").contentType("application/json").content("{}"), "admin", admin))
                .andExpect(status().isBadRequest()).andExpect(jsonPath("$.campos").isArray());

        ObjectNode dados = (ObjectNode) json.readTree(lista.getResponse().getContentAsByteArray())
                .path("itens").path(0).path("dados");
        dados.put("severidade", "High");
        dados.put("acaoTomada", "Ignored");
        mvc.perform(escrever(put(caminho).contentType("application/json").content(dados.toString()), "admin", admin))
                .andExpect(status().isOk()).andExpect(jsonPath("$.dados.severidade").value("High"));

        var criada = mvc.perform(escrever(post("/api/ataques").contentType("application/json")
                        .content(dados.toString()), "admin", admin))
                .andExpect(status().isCreated()).andExpect(header().exists("Location")).andReturn();
        long novoId = json.readTree(criada.getResponse().getContentAsByteArray()).path("id").asLong();
        try {
            var local = criada.getResponse().getHeader("Location");
            mvc.perform(autenticar(get(local), "consulta")).andExpect(status().isOk());
            mvc.perform(escrever(delete(local), "admin", admin)).andExpect(status().isNoContent());
        } finally {
            jdbc.sql("delete from ataques_ciberneticos where id = :id").param("id", novoId).update();
        }

        var relatorio = gerarRelatorio(tipo, consulta);
        assertThat(relatorio.path("filtros").path("tipo").asText()).isEqualTo(tipo);
        assertThat(relatorio.path("total").asLong()).isEqualTo(1);
        assertThat(relatorio.path("altaSeveridade").asLong()).isEqualTo(1);
        assertThat(relatorio.path("altaSeveridadeIgnorada").asLong()).isEqualTo(1);
        assertThat(relatorio.path("porTipoESeveridade").size()).isEqualTo(1);
        var faixa = relatorio.path("porTipoESeveridade").get(0);
        assertThat(faixa.path("tipo").asText()).isEqualTo(tipo);
        assertThat(faixa.path("severidade").asText()).isEqualTo("High");
        assertThat(faixa.path("quantidade").asLong()).isEqualTo(1);
        assertThat(relatorio.path("porAcao").size()).isEqualTo(1);
        var acao = relatorio.path("porAcao").get(0);
        assertThat(acao.path("acao").asText()).isEqualTo("Ignored");
        assertThat(acao.path("quantidade").asLong()).isEqualTo(1);
        assertThat(acao.path("altaSeveridade").asLong()).isEqualTo(1);

        mvc.perform(escrever(delete(caminho), "admin", admin)).andExpect(status().isNoContent());
        mvc.perform(autenticar(get(caminho), "consulta")).andExpect(status().isNotFound());
        mvc.perform(autenticar(get("/api/ataques/estatisticas").param("tipo", tipo), "consulta"))
                .andExpect(status().isOk()).andExpect(jsonPath("$").isEmpty());

        var vazio = gerarRelatorio(tipo, consulta);
        assertThat(vazio.path("total").asLong()).isZero();
        assertThat(vazio.path("porTipoESeveridade").isEmpty()).isTrue();
        assertThat(vazio.path("porAcao").isEmpty()).isTrue();
    }

    private JsonNode gerarRelatorio(String tipo, Cookie consulta) throws Exception {
        var resposta = mvc.perform(escrever(post("/api/relatorios").param("tipo", tipo), "consulta", consulta))
                .andExpect(status().isAccepted()).andExpect(header().exists("Location")).andReturn();
        var statusUrl = resposta.getResponse().getHeader("Location");
        mvc.perform(autenticar(get(statusUrl), "admin")).andExpect(status().isNotFound());
        for (int i = 0; i < 50; i++) {
            var resultado = mvc.perform(autenticar(get(statusUrl + "/resultado"), "consulta")).andReturn();
            if (resultado.getResponse().getStatus() == 200) {
                return json.readTree(resultado.getResponse().getContentAsByteArray());
            }
            assertThat(resultado.getResponse().getStatus()).isEqualTo(409);
            Thread.sleep(50);
        }
        throw new AssertionError("O relatório não foi concluído no tempo do teste");
    }

    private Cookie sessao(String usuario, boolean admin) throws Exception {
        MvcResult resultado = mvc.perform(autenticar(get("/api/sessao"), usuario))
                .andExpect(status().isOk()).andExpect(jsonPath("$.admin").value(admin)).andReturn();
        var cookie = resultado.getResponse().getCookie("XSRF-TOKEN");
        assertThat(cookie).isNotNull();
        return cookie;
    }

    private MockHttpServletRequestBuilder escrever(MockHttpServletRequestBuilder req, String usuario, Cookie csrf) {
        return autenticar(req, usuario).cookie(csrf).header("X-XSRF-TOKEN", csrf.getValue());
    }

    private MockHttpServletRequestBuilder autenticar(MockHttpServletRequestBuilder req, String usuario) {
        return autenticar(req, usuario, "senha-" + usuario + "-teste");
    }

    private MockHttpServletRequestBuilder autenticar(MockHttpServletRequestBuilder req, String usuario, String senha) {
        String par = java.util.Base64.getEncoder().encodeToString(
                (usuario + ":" + senha).getBytes(StandardCharsets.UTF_8));
        return req.header("Authorization", "Basic " + par);
    }
}
