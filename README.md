# Cybersec

Trabalho de Análise e Desenvolvimento de Sistemas. O perfil `importacao` carrega o CSV no PostgreSQL. A execução padrão usa a mesma base para a API e a página web.

## Ambiente no Windows

- Java 25 com `javac`, Maven 3.9.x e PostgreSQL.
- Baixe e extraia `cybersecurity_attacks.csv` na raiz do repositório. Se o CSV estiver em outra pasta, defina `CSV_PATH` com o caminho completo do arquivo. [Dataset no Kaggle, versão 36](https://www.kaggle.com/datasets/teamincribo/cyber-security-attacks/versions/36?resource=download).
- Em um servidor PostgreSQL próprio, rode como administrador `CREATE ROLE cybersec LOGIN;` e `CREATE DATABASE cybersec OWNER cybersec;`. No `psql`, defina a senha com `\password cybersec`.

```powershell
java -version
mvn -version
$env:DB_URL = 'jdbc:postgresql://localhost:5432/cybersec'
$env:DB_USER = 'cybersec'
$cred = Get-Credential -UserName cybersec -Message 'Senha do PostgreSQL'
$env:DB_PASSWORD = $cred.GetNetworkCredential().Password
```

O exemplo usa o PostgreSQL em `localhost:5432`. Ajuste `DB_URL`, `DB_USER` e a senha conforme seu ambiente. A importação e a aplicação web devem apontar para o mesmo banco.

Se o Java e o Maven estiverem disponíveis apenas pelo IntelliJ, substitua o caminho conforme sua instalação.

```powershell
$ide = 'C:\Program Files\JetBrains\IntelliJ IDEA 2026.3.1'
$env:JAVA_HOME = "$ide\jbr"
$env:Path = "$env:JAVA_HOME\bin;$ide\plugins\maven-plugin\lib\maven3\bin;$env:Path"
```

## Etapa 1 — Importação e conferência

Com o PostgreSQL em execução e o terminal configurado, rode este comando uma vez na raiz do repositório.

```powershell
mvn '-Dspring-boot.run.profiles=importacao' spring-boot:run
```

Confira no terminal quantos registros foram inseridos. Para verificar a proteção contra duplicatas, rode o mesmo comando novamente. Ao reimportar o mesmo CSV após uma carga bem-sucedida, o total de registros inseridos deve ser zero.

Para conferir os dados por SQL, conecte o `psql` ao mesmo banco indicado em `DB_URL`. Com a configuração de exemplo, use o comando abaixo.

```powershell
psql -h localhost -p 5432 -U cybersec -d cybersec
```

```sql
SELECT count(*) AS total,
       count(DISTINCT hash_origem) AS hashes_importados,
       count(*) FILTER (WHERE excluido_em IS NULL) AS ativos
FROM ataques_ciberneticos;

SELECT tipo_ataque, count(*) AS quantidade
FROM ataques_ciberneticos
GROUP BY tipo_ataque
ORDER BY tipo_ataque;
```

O importador registra quatro contadores no log e produz `importacao-erros.csv` com registro, campo e motivo de cada rejeição. A numeração começa no primeiro registro de dados e uma quebra de linha dentro de aspas faz parte do mesmo registro. Use `CSV_ERRORS` para mudar o caminho do relatório. Uma nova execução escreve um relatório para aquela execução.

Falhas de validação rejeitam o registro e permitem continuar. Se o parser perder a estrutura do CSV ou houver falha de banco, a execução termina com erro. Os registros já confirmados continuam gravados e uma nova execução pode retomá-los com segurança.

### Campos com valores vazios na versão 36

| Campo no CSV | Registros vazios |
| --- | ---: |
| Malware Indicators | 20.000 |
| Alerts/Warnings | 20.067 |
| Proxy Information | 19.851 |
| Firewall Logs | 19.961 |
| IDS/IPS Alerts | 20.050 |

Na validação da versão 36 com Spring Data JPA, a primeira carga em um banco vazio leu e inseriu 40.000 registros, sem rejeições. A segunda leu os mesmos 40.000, inseriu zero e classificou todos como duplicados. A consulta SQL, repetida após cada carga, retornou 40.000 linhas, 40.000 hashes distintos e 40.000 linhas ativas.

## Etapa 2 — API e página

Use o mesmo terminal da importação. Se abrir outro, defina `DB_URL`, `DB_USER` e `DB_PASSWORD` novamente com os mesmos valores. Escolha duas senhas diferentes para as contas abaixo. As credenciais ficam no ambiente do processo.

```powershell
$consulta = Get-Credential -UserName consulta -Message 'Escolha a senha da conta de consulta'
$admin = Get-Credential -UserName admin -Message 'Escolha a senha da conta administrativa'
$env:APP_CONSULTA_PASSWORD = $consulta.GetNetworkCredential().Password
$env:APP_ADMIN_PASSWORD = $admin.GetNetworkCredential().Password
mvn spring-boot:run
```

Abra [a página](http://127.0.0.1:8080/) e [o Swagger UI](http://127.0.0.1:8080/swagger-ui.html). A conta `consulta` lista, abre registros, vê estatísticas e gera relatórios. A conta `admin` também pode criar, editar e excluir. Na apresentação, faça as alterações em um registro de teste. Ao excluir, ele sai da listagem, da consulta por ID e das estatísticas.

| Método e rota | Resultado |
| --- | --- |
| `GET /api/csrf` | `204`, inicialização do cookie CSRF sem autenticação |
| `POST /api/cadastro` | `201`, conta criada com perfil de consulta, `400` para dados inválidos ou `409` para usuário indisponível |
| `GET /api/sessao` | `200`, papel disponível e inicialização do cookie CSRF |
| `GET /api/ataques` | `200`, página de registros ativos |
| `GET /api/ataques/{id}` | `200` ou `404` |
| `GET /api/ataques/estatisticas` | `200`, contagem dos ativos por tipo |
| `POST /api/ataques` | `201` com cabeçalho `Location` |
| `PUT /api/ataques/{id}` | `200`, substitui os 25 campos editáveis |
| `DELETE /api/ataques/{id}` | `204`, exclusão lógica |
| `POST /api/relatorios` | `202` com ID e cabeçalho `Location` |
| `GET /api/relatorios/{id}` | `200`, estado e URL do resultado quando disponível |
| `GET /api/relatorios/{id}/resultado` | `200` com filtros, indicadores, matriz tipo × severidade e ações, `409` enquanto pendente ou `500` se o processamento falhou |

Aceita filtros combináveis `tipo`, `severidade`, `protocolo`, `inicio` e `fim` na lista, nas estatísticas e na solicitação de relatório. Os filtros textuais são exatos. O período recebe data e hora ISO local, com início inclusivo e fim exclusivo. A lista usa página a partir de zero e tamanho de 1 a 100. As respostas de erro aceitam `Accept-Language: pt-BR` ou `en`.

Na página, o seletor **Tipo** começa em **Todos os tipos** e oferece os tipos ativos retornados pelas estatísticas sem filtros. A página atualiza essas opções após alterações no cadastro.

Na tela de acesso, use **Criar conta** e informe usuário e senha. O nome de usuário é salvo em minúsculas e a senha é armazenada como hash BCrypt no PostgreSQL. Qualquer pessoa com acesso à página pode criar uma conta com permissão para consultar registros e gerar relatórios. Os nomes `consulta`, `admin` e `walmir` são reservados para as contas configuradas por variáveis de ambiente.

Para usar o cadastro pela API, acesse `GET /api/csrf` e envie os campos JSON `usuario` e `senha` para `POST /api/cadastro` com o cookie `XSRF-TOKEN` e seu valor no cabeçalho `X-XSRF-TOKEN`.

As rotas de ataques, relatórios e sessão usam HTTP Basic. Para inicializar o token CSRF, consulte `GET /api/sessao` autenticado ou `GET /api/csrf`. Envie o cookie e o cabeçalho nas requisições de escrita. A página faz isso automaticamente. No Swagger, use **Authorize** para as rotas protegidas. Credenciais ausentes ou inválidas retornam `401` quando a requisição chega à autenticação. Escritas sem CSRF válido ou sem o papel necessário retornam `403`.

```powershell
curl.exe -u consulta "http://127.0.0.1:8080/api/ataques?tipo=DDoS&protocolo=TCP&pagina=0&tamanho=3"
curl.exe -u consulta "http://127.0.0.1:8080/api/ataques/estatisticas"
curl.exe -i -H "Accept-Language: en" "http://127.0.0.1:8080/api/ataques"
```

O relatório de severidade e ações usa os filtros aplicados para cruzar tipo e severidade, mostrar a participação de cada ação e destacar ataques de alta severidade marcados como ignorados. O PostgreSQL agrega os registros ativos por tipo, severidade e ação em uma consulta executada por `CompletableFuture`. Cada usuário acessa os próprios relatórios. O estado é mantido em memória por até uma hora e sujeito ao limite de 256 entradas. A fila tem 32 posições e devolve `503` quando cheia. Após reiniciar o servidor, solicite o relatório novamente.

### Testes

Use `mvn test` para rodar os testes unitários. Para incluir os testes de integração, configure `DB_URL`, `DB_USER` e `DB_PASSWORD` para o PostgreSQL de teste e execute os comandos abaixo.

```powershell
$env:RUN_POSTGRES_IT = 'true'
mvn test
Remove-Item Env:RUN_POSTGRES_IT
```

O teste cria registros identificáveis e remove suas próprias linhas ao terminar. A suíte valida o cadastro de contas, o login, as permissões, a documentação OpenAPI e a preservação da exclusão lógica depois de editar e reimportar uma linha.

### Decisões para a apresentação

- `AtaqueCibernetico` é a entidade JPA. O objeto de valor `DadosAtaque` agrupa as 25 colunas na mesma tabela. Datas do CSV não têm fuso e usam `LocalDateTime`. A pontuação usa `BigDecimal`.
- A interface define o contrato de validação. A classe abstrata verifica o formato tabular e delega as regras de campos ao conversor, que reutiliza as restrições de Bean Validation.
- Cada campo original em UTF-8 recebe um prefixo com seu comprimento em bytes antes do SHA-256. Assim, vírgulas e outras fronteiras dentro dos valores não causam ambiguidades na entrada do hash.
- O PostgreSQL arbitra a concorrência pela restrição `UNIQUE` e pelo `INSERT … ON CONFLICT DO NOTHING`. O importador executa essa consulta nativa via Spring Data JPA. O resultado da operação indica se inseriu uma linha ou se o hash já existia. A API usa o mesmo repositório para suas operações.
- A exclusão lógica preenche `excluido_em`. Edições e exclusões mantêm `hash_origem` na linha, de modo que uma reimportação encontra o registro original mesmo depois dessas operações.

## Git

O `.gitignore` exclui o CSV na raiz, os dados locais do PostgreSQL, o relatório padrão de importação e os arquivos locais de configuração. Confira os arquivos antes de fazer o commit.

Se você clonou o repositório e está trabalhando na branch `main`, confira a URL do `origin` e publique as alterações.

```powershell
git remote -v
git status --short
git add .
git diff --cached --stat
git commit -m "Descreve as alterações"
git push origin main
```

Para a primeira publicação de um repositório criado localmente, crie um repositório vazio no GitHub. Se ainda não houver um remoto `origin`, configure-o com `git remote add origin URL_DO_REPOSITORIO` antes do primeiro push.
