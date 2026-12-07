"use strict";

const $ = id => document.getElementById(id);
const campos = [
    ["dataHora", "Data e hora", "datetime-local", true],
    ["ipOrigem", "IP de origem", "text", true],
    ["ipDestino", "IP de destino", "text", true],
    ["portaOrigem", "Porta de origem", "number", true],
    ["portaDestino", "Porta de destino", "number", true],
    ["protocolo", "Protocolo", "text", true],
    ["tamanhoPacote", "Tamanho do pacote", "number", true],
    ["tipoPacote", "Tipo de pacote", "text", true],
    ["tipoTrafego", "Tipo de tráfego", "text", true],
    ["payload", "Payload", "textarea", true],
    ["indicadoresMalware", "Indicadores de malware", "text", false],
    ["pontuacaoAnomalia", "Pontuação de anomalia", "number", true],
    ["alertas", "Alertas", "text", false],
    ["tipoAtaque", "Tipo de ataque", "text", true],
    ["assinaturaAtaque", "Assinatura", "text", true],
    ["acaoTomada", "Ação tomada", "text", true],
    ["severidade", "Severidade", "text", true],
    ["informacoesUsuario", "Informações do usuário", "text", true],
    ["informacoesDispositivo", "Informações do dispositivo", "text", true],
    ["segmentoRede", "Segmento da rede", "text", true],
    ["geolocalizacao", "Geolocalização", "text", true],
    ["informacoesProxy", "Informações de proxy", "text", false],
    ["logsFirewall", "Logs de firewall", "text", false],
    ["alertasIdsIps", "Alertas IDS/IPS", "text", false],
    ["origemLog", "Origem do log", "text", true]
];
const filtros = $("filtros");
const editor = $("editor");
const registro = $("registro");
const numero = new Intl.NumberFormat("pt-BR");
const percentual = new Intl.NumberFormat("pt-BR", {style: "percent", maximumFractionDigits: 1});
const severidades = new Map([["High", "Alta"], ["Medium", "Média"], ["Low", "Baixa"]]);
const acoes = new Map([["Blocked", "Bloqueado"], ["Ignored", "Ignorado"], ["Logged", "Registrado"]]);
let credencial;
let sessao;
let pagina = 0;
let consulta = new URLSearchParams();
let idEmEdicao;
let versaoConsulta = 0;
let versaoAcesso = 0;

function aviso(mensagem, erro = false, painel = $("aviso")) {
    painel.hidden = !mensagem;
    painel.textContent = mensagem;
    painel.classList.toggle("erro", erro);
}

async function api(caminho, opcoes = {}) {
    const headers = new Headers({
        Accept: "application/json",
        "X-Requested-With": "XMLHttpRequest"
    });
    if (credencial) headers.set("Authorization", credencial);
    if (opcoes.body !== undefined) {
        headers.set("Content-Type", "application/json");
    }
    if (opcoes.method && opcoes.method !== "GET") {
        const csrf = document.cookie.split("; ").find(cookie => cookie.startsWith("XSRF-TOKEN="));
        if (csrf) headers.set("X-XSRF-TOKEN", decodeURIComponent(csrf.slice("XSRF-TOKEN=".length)));
    }
    const resposta = await fetch(caminho, {...opcoes, headers});
    if (!resposta.ok) {
        const erro = await resposta.json().catch(() => ({}));
        const camposInvalidos = erro.campos?.map(campo => campo.campo + " — " + campo.motivo);
        throw new Error([erro.detail || "Falha HTTP " + resposta.status, ...(camposInvalidos || [])].join(" "));
    }
    return resposta.status === 204 ? null : resposta.json();
}

function botao(texto, executar) {
    const elemento = document.createElement("button");
    elemento.type = "button";
    elemento.className = "secundario";
    elemento.textContent = texto;
    elemento.addEventListener("click", executar);
    return elemento;
}

function mostrarEstatisticas(destino, dados) {
    destino.replaceChildren();
    for (const linha of dados) {
        const item = document.createElement("li");
        item.textContent = linha.tipo + " · " + numero.format(linha.quantidade);
        destino.append(item);
    }
    if (!dados.length) {
        const item = document.createElement("li");
        item.textContent = "Nenhum registro para os filtros aplicados.";
        destino.append(item);
    }
}

function adicionarLinha(tabela, valores, cabecalho = false) {
    const linha = tabela.insertRow();
    for (const [indice, valor] of valores.entries()) {
        const titulo = cabecalho || indice === 0;
        const celula = document.createElement(titulo ? "th" : "td");
        if (titulo) celula.scope = cabecalho ? "col" : "row";
        celula.textContent = valor;
        linha.append(celula);
    }
}

function mostrarRelatorio(dados) {
    const {tipo, severidade, protocolo, inicio, fim} = dados.filtros;
    const escopo = [
        tipo && "Tipo: " + tipo,
        severidade && "Severidade: " + (severidades.get(severidade) ?? severidade),
        protocolo && "Protocolo: " + protocolo,
        inicio && "A partir de " + inicio.replace("T", " "),
        fim && "Antes de " + fim.replace("T", " ")
    ].filter(Boolean);
    $("filtros-relatorio").textContent = escopo.join(" · ") || "Todos os ataques ativos";
    $("relatorio-total").textContent = numero.format(dados.total);
    $("relatorio-alta").textContent = numero.format(dados.altaSeveridade);
    $("relatorio-ignorada").textContent = numero.format(dados.altaSeveridadeIgnorada);

    const tabelaSeveridades = $("relatorio-severidades");
    tabelaSeveridades.tHead.replaceChildren();
    tabelaSeveridades.tBodies[0].replaceChildren();
    const porTipo = new Map();
    const colunas = new Set();
    for (const faixa of dados.porTipoESeveridade) {
        if (!porTipo.has(faixa.tipo)) porTipo.set(faixa.tipo, []);
        porTipo.get(faixa.tipo).push(faixa);
        colunas.add(faixa.severidade);
    }
    const ordenadas = [...severidades.keys()].filter(chave => colunas.has(chave));
    ordenadas.push(...[...colunas].filter(chave => !severidades.has(chave)).sort());
    adicionarLinha(tabelaSeveridades.tHead,
        ["Tipo", ...ordenadas.map(chave => severidades.get(chave) ?? chave), "Total"], true);
    for (const [tipoAtaque, faixas] of porTipo) {
        const contagens = new Map(faixas.map(faixa => [faixa.severidade, faixa.quantidade]));
        const totalTipo = faixas.reduce((soma, faixa) => soma + faixa.quantidade, 0);
        adicionarLinha(tabelaSeveridades.tBodies[0],
            [tipoAtaque, ...ordenadas.map(chave => numero.format(contagens.get(chave) ?? 0)), numero.format(totalTipo)]);
    }

    const linhasAcoes = $("relatorio-acoes").tBodies[0];
    linhasAcoes.replaceChildren();
    for (const acao of dados.porAcao) {
        adicionarLinha(linhasAcoes, [
            acoes.get(acao.acao) ?? acao.acao, numero.format(acao.quantidade),
            percentual.format(acao.quantidade / dados.total), numero.format(acao.altaSeveridade)
        ]);
    }
}

function atualizarOpcoesTipo(tipos) {
    const seletor = filtros.elements.namedItem("tipo");
    const selecionado = seletor.value;
    const valores = new Set(tipos.map(item => item.tipo));
    seletor.options.length = 1;
    for (const tipo of valores) {
        seletor.add(new Option(tipo, tipo));
    }
    seletor.value = valores.has(selecionado) ? selecionado : "";
    return valores;
}

async function carregar(alvo = 0, atualizarTipos = false) {
    const pedido = ++versaoConsulta;
    try {
        const paginada = new URLSearchParams(consulta);
        paginada.set("pagina", alvo);
        const [dados, totais, totaisSemFiltro] = await Promise.all([
            api("/api/ataques?" + paginada),
            api("/api/ataques/estatisticas?" + consulta),
            atualizarTipos && consulta.size ? api("/api/ataques/estatisticas") : null
        ]);
        if (pedido !== versaoConsulta) return;
        if (atualizarTipos || !consulta.size) {
            const tipos = atualizarOpcoesTipo(totaisSemFiltro ?? totais);
            if (consulta.has("tipo") && !tipos.has(consulta.get("tipo"))) {
                consulta.delete("tipo");
                return carregar();
            }
        }
        if (!dados.itens.length && dados.paginas > 0 && alvo >= dados.paginas) {
            return carregar(dados.paginas - 1);
        }
        pagina = dados.pagina;
        $("total").textContent = numero.format(dados.total) + " registro(s)";
        $("pagina").textContent = dados.paginas ? (pagina + 1) + " de " + dados.paginas : "Sem páginas";
        $("anterior").disabled = pagina === 0;
        $("proxima").disabled = pagina + 1 >= dados.paginas;
        $("linhas").replaceChildren();
        for (const item of dados.itens) {
            const linha = $("linhas").insertRow();
            for (const campo of ["dataHora", "tipoAtaque", "severidade", "protocolo", "ipOrigem"]) {
                const valor = item.dados[campo];
                linha.insertCell().textContent = campo === "dataHora" ? valor.replace("T", " ") : valor;
            }
            linha.insertCell().append(botao(sessao.admin ? "Editar" : "Ver", () => abrir(item)));
        }
        mostrarEstatisticas($("estatisticas"), totais);
        aviso("");
    } catch (erro) {
        if (pedido === versaoConsulta) aviso(erro.message, true);
    }
}

for (const [nome, rotulo, tipo, obrigatorio] of campos) {
    const label = document.createElement("label");
    label.textContent = rotulo;
    const campo = document.createElement(tipo === "textarea" ? "textarea" : "input");
    campo.name = nome;
    campo.required = obrigatorio;
    if (tipo === "textarea") {
        label.classList.add("amplo");
    } else {
        campo.type = tipo;
        if (tipo === "datetime-local") campo.step = "1";
        if (nome === "pontuacaoAnomalia") {
            campo.step = "any";
            campo.min = "0";
            campo.max = "100";
        } else if (nome.startsWith("porta")) {
            campo.min = "0";
            campo.max = "65535";
        } else if (nome === "tamanhoPacote") {
            campo.min = "1";
        }
    }
    label.append(campo);
    $("campos").append(label);
}

function abrir(item) {
    idEmEdicao = item?.id;
    $("titulo-editor").textContent = item ? "Ataque #" + item.id : "Novo ataque";
    aviso("", false, $("erro-editor"));
    for (const [nome] of campos) {
        const campo = registro.elements.namedItem(nome);
        campo.value = item?.dados[nome] ?? "";
        campo.readOnly = !sessao.admin;
    }
    $("salvar").hidden = !sessao.admin;
    $("excluir").hidden = !sessao.admin || !item;
    editor.showModal();
}

function exibirCadastro(aberto) {
    $("login").hidden = aberto;
    $("cadastro").hidden = !aberto;
    $("titulo-acesso").textContent = aberto ? "Criar conta" : "Acessar registros";
    $(aberto ? "cadastro" : "login").elements.namedItem("usuario").focus();
}

$("criar-conta").addEventListener("click", () => {
    aviso("");
    exibirCadastro(true);
});

$("voltar-login").addEventListener("click", () => {
    $("cadastro").reset();
    aviso("");
    exibirCadastro(false);
});

$("cadastro").addEventListener("submit", async evento => {
    evento.preventDefault();
    const form = evento.currentTarget;
    const botoes = form.querySelectorAll("button");
    const dados = Object.fromEntries(new FormData(form));
    botoes.forEach(botao => botao.disabled = true);
    aviso("");
    try {
        await api("/api/csrf");
        const conta = await api("/api/cadastro", {method: "POST", body: JSON.stringify(dados)});
        form.reset();
        $("login").elements.namedItem("usuario").value = conta.usuario;
        $("login").elements.namedItem("senha").value = "";
        exibirCadastro(false);
        $("login").elements.namedItem("senha").focus();
        aviso("Conta criada. Entre com a senha que você cadastrou.");
    } catch (erro) {
        aviso(erro.message, true);
    } finally {
        botoes.forEach(botao => botao.disabled = false);
    }
});

$("login").addEventListener("submit", async evento => {
    evento.preventDefault();
    const form = evento.currentTarget;
    const entrar = form.querySelector("button");
    const dados = new FormData(form);
    const bytes = new TextEncoder().encode(dados.get("usuario") + ":" + dados.get("senha"));
    credencial = "Basic " + btoa(String.fromCharCode(...bytes));
    entrar.disabled = true;
    $("criar-conta").disabled = true;
    try {
        sessao = await api("/api/sessao");
        form.reset();
        $("sair").hidden = false;
        $("acesso").hidden = true;
        $("conteudo").hidden = false;
        $("novo").hidden = !sessao.admin;
        await carregar();
    } catch (erro) {
        credencial = undefined;
        aviso(erro.message, true);
    } finally {
        entrar.disabled = false;
        $("criar-conta").disabled = false;
    }
});

$("sair").addEventListener("click", () => {
    ++versaoConsulta;
    ++versaoAcesso;
    credencial = undefined;
    sessao = undefined;
    consulta = new URLSearchParams();
    filtros.reset();
    $("linhas").replaceChildren();
    $("estatisticas").replaceChildren();
    $("resultado-relatorio").hidden = true;
    $("estado-relatorio").hidden = true;
    $("gerar").disabled = false;
    $("conteudo").hidden = true;
    $("acesso").hidden = false;
    $("sair").hidden = true;
    aviso("");
    $("login").elements.namedItem("usuario").focus();
});

filtros.addEventListener("submit", evento => {
    evento.preventDefault();
    consulta = new URLSearchParams([...new FormData(filtros)].filter(([, valor]) => valor));
    carregar();
});
filtros.addEventListener("reset", () => {
    consulta = new URLSearchParams();
    if (sessao) carregar();
});
$("anterior").addEventListener("click", () => carregar(pagina - 1));
$("proxima").addEventListener("click", () => carregar(pagina + 1));
$("novo").addEventListener("click", () => abrir());
$("fechar").addEventListener("click", () => editor.close());

async function gravar(metodo, dados) {
    $("salvar").disabled = true;
    $("excluir").disabled = true;
    try {
        const caminho = "/api/ataques" + (idEmEdicao ? "/" + idEmEdicao : "");
        await api(caminho, {method: metodo, body: dados === undefined ? undefined : JSON.stringify(dados)});
        editor.close();
        await carregar(pagina, true);
    } catch (erro) {
        aviso(erro.message, true, $("erro-editor"));
    } finally {
        $("salvar").disabled = false;
        $("excluir").disabled = false;
    }
}
registro.addEventListener("submit", evento => {
    evento.preventDefault();
    const dados = Object.fromEntries(campos.map(([nome, , tipo]) => {
        const valor = registro.elements.namedItem(nome).value;
        return [nome, valor === "" ? null : tipo === "number" ? Number(valor) : valor];
    }));
    gravar(idEmEdicao ? "PUT" : "POST", dados);
});
$("excluir").addEventListener("click", () => {
    if (window.confirm("Excluir o ataque #" + idEmEdicao + "?")) gravar("DELETE");
});

$("gerar").addEventListener("click", async () => {
    const acessoAtual = versaoAcesso;
    $("gerar").disabled = true;
    $("resultado-relatorio").hidden = true;
    aviso("Solicitando relatório…", false, $("estado-relatorio"));
    try {
        let status = await api("/api/relatorios?" + consulta, {method: "POST"});
        for (let i = 0; i < 30 && status.estado === "PENDENTE"; i++) {
            await new Promise(resolve => setTimeout(resolve, 1000));
            if (acessoAtual !== versaoAcesso) return;
            status = await api("/api/relatorios/" + status.id);
        }
        if (acessoAtual !== versaoAcesso) return;
        if (status.estado === "CONCLUIDO") {
            const dados = await api(status.resultado);
            if (acessoAtual !== versaoAcesso) return;
            if (!dados.total) {
                aviso("Nenhum ataque ativo corresponde aos filtros do relatório.", false, $("estado-relatorio"));
                return;
            }
            mostrarRelatorio(dados);
            $("resultado-relatorio").hidden = false;
            aviso("Relatório concluído", false, $("estado-relatorio"));
        } else {
            const estado = status.estado === "FALHOU" ? "Falha no relatório" : "Relatório ainda em processamento";
            aviso(estado + " · " + status.id, false, $("estado-relatorio"));
        }
    } catch (erro) {
        if (acessoAtual === versaoAcesso) aviso(erro.message, true, $("estado-relatorio"));
    } finally {
        if (acessoAtual === versaoAcesso) $("gerar").disabled = false;
    }
});
