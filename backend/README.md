# VibeCheck — backend

API FastAPI para o frontend do VibeCheck. Faz a análise estática de segurança no servidor,
com **41 regras** (40 para código e uma para manifestos), em paridade com o scanner local
do frontend, e acrescenta contas de usuário, sessões,
recuperação de senha e histórico persistente por usuário.

As análises por regras usam o formato das interfaces `Analysis` e `Finding` do frontend.
A checagem SCA online é um complemento exclusivo do backend e pode acrescentar achados e
`onlineDependencyCheck`; o scanner local do frontend não faz chamadas externas.

## Executar

Python 3.12 é a versão usada nos testes e no contêiner do projeto.

```bash
python -m venv .venv && source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -r requirements-dev.txt
pytest                                                   # rode antes de tudo
uvicorn app.main:app --reload                             # http://localhost:8000
```

Documentação interativa: http://localhost:8000/docs

No frontend, crie `.env.local` com `VITE_API_URL=http://localhost:8000` e rode `npm run dev`.
Sem essa variável o frontend continua funcionando 100% local, como antes.

## Deploy no Vercel

O módulo `app.main` exporta a instância FastAPI `app` exigida pelo runtime do
Vercel. Configure `VIBECHECK_DB_ENGINE=mysql` e as variáveis
`VIBECHECK_DB_HOST`, `VIBECHECK_DB_PORT`, `VIBECHECK_DB_NAME`,
`VIBECHECK_DB_USER` e `VIBECHECK_DB_PASSWORD` para usar um banco MySQL
persistente. O SQLite local não deve ser usado para dados de produção em funções
serverless, pois o armazenamento local não é persistente entre execuções.

Em desenvolvimento, para entrar com a conta que a tela de login já exibe:
`VIBECHECK_SEED_DEMO_USER=true` cria `demo@vibecheck.dev` / `vibecheck2026`.
**É uma credencial pública; nunca ligue isso em ambiente exposto.**
Defina `VIBECHECK_ENV=production` no deploy. A inicialização então rejeita a
credencial de demonstração, CORS com `*` e senha de banco vazia ou igual ao
valor de exemplo.

O custo atual de senha é scrypt `N=2**17, r=8`, aproximadamente 128 MiB por
operação (`maxmem` de 192 MiB). Um semáforo serializa operações scrypt por
processo; os limites de login são 5 tentativas por IP/e-mail e 20 por IP a cada
15 minutos. Cada worker tem seu próprio semáforo e limitadores, então dimensione
a memória para o número de workers. Hashes antigos continuam válidos e são
atualizados após login bem-sucedido.

Docker: `docker build -t vibecheck-api . && docker run -p 8000:8000 -v vibecheck-data:/srv/data vibecheck-api`

## Rotas

| Método | Rota | Auth | Descrição |
|---|---|---|---|
| GET | `/api/health` | — | Conexão com o banco e nº de regras (`503 degraded` se o banco falhar) |
| GET | `/api/rules` | — | Metadados das regras |
| POST | `/api/auth/register` | — | `{email, password}` → `{token, user}` (201) |
| POST | `/api/auth/login` | — | `{email, password}` → `{token, user}` |
| POST | `/api/auth/logout` | Bearer | Encerra a sessão atual (204) |
| GET | `/api/auth/me` | Bearer | Usuário da sessão |
| POST | `/api/auth/password-reset` | — | `{email}` → 202, **mesma resposta exista a conta ou não** |
| POST | `/api/auth/password-reset/confirm` | — | `{token, newPassword}` → 204; encerra todas as sessões |
| POST | `/api/analyses` | Bearer | `{filename, source}` → `Analysis` (201) e grava no histórico |
| GET | `/api/analyses` | Bearer | Histórico (até 20, mais recentes primeiro) |
| GET | `/api/analyses/{id}` | Bearer | Uma análise (só se for do usuário) |
| DELETE | `/api/analyses` | Bearer | Limpa o histórico do usuário (204) |
| POST | `/api/repositories/analyses` | Bearer | Envia ZIP, analisa e salva (201); limite padrão de 25 MB e 5 análises por usuário/hora |
| POST | `/api/repositories/git-analyses` | Bearer | Baixa e analisa repositório GitHub/GitLab via HTTPS (`repoUrl`, `ref?`, `accessToken?` nunca persistido); proteção contra SSRF e limite padrão de 25 MB |
| GET | `/api/repositories/analyses` | Bearer | Histórico resumido de repositórios do usuário |
| GET | `/api/repositories/analyses/{id}` | Bearer | Detalhes de uma análise de repositório do usuário |

Erros vêm como `{"detail": "mensagem em português"}`, que é o que o frontend exibe.

## Configuração

Variáveis de ambiente (todas opcionais; veja `.env.example`):

| Variável | Padrão | Para quê |
|---|---|---|
| `VIBECHECK_ENV` | `development` | Ativa validações rígidas quando `production` |
| `VIBECHECK_DB_ENGINE` | `sqlite` | Motor de banco (`sqlite`, `mysql` ou `postgres`) |
| `VIBECHECK_DB_PATH` | `data/vibecheck.db` | Arquivo SQLite |
| `VIBECHECK_DB_HOST/PORT/NAME/USER/PASSWORD` | `127.0.0.1:3306/vibecheck` | Conexão MySQL |
| `VIBECHECK_DB_URL` | — | URL de conexão PostgreSQL; use a URL privada do Render no deploy |
| `VIBECHECK_CORS_ORIGINS` | `http://localhost:5173,http://127.0.0.1:5173` | Origens do frontend (CORS) |
| `VIBECHECK_FRONTEND_URL` | `http://localhost:5173` | Base do link de recuperação |
| `VIBECHECK_SMTP_HOST/PORT/USER/PASSWORD/FROM/STARTTLS` | — | E-mail de recuperação |
| `VIBECHECK_SESSION_TTL_HOURS` | 168 | Validade da sessão |
| `VIBECHECK_RESET_TTL_MINUTES` | 30 | Validade do link de recuperação |
| `VIBECHECK_MAX_SOURCE_BYTES` | 1000000 | Limite do código (bytes UTF-8) |
| `VIBECHECK_MAX_REPO_ZIP_BYTES` | 25000000 | Limite do ZIP de `/api/repositories/analyses` |
| `VIBECHECK_MAX_HISTORY` | 20 | Análises mantidas por usuário |
| `VIBECHECK_MAX_LINE_CHARS` | 1000 | Truncamento de linha antes das regex |
| `VIBECHECK_SCAN_TIMEOUT_SECONDS` | 10 | Orçamento de tempo por análise |
| `VIBECHECK_RATE_LIMIT` | true | Limites de taxa |
| `VIBECHECK_ONLINE_DEPS` | false | Consulta opcional de dependências no OSV, PyPI e npm |
| `VIBECHECK_SEED_DEMO_USER` | false | Cria o usuário de demonstração (não usar em produção) |
| `AI_ENABLED` | false | Ativa a triagem opcional OpenAI-compatible |
| `AI_BASE_URL` | — | Endpoint de chat completions (HTTPS; HTTP apenas localhost) |
| `AI_API_KEY` | — | Chave do provedor, somente em variável de ambiente |
| `AI_MODEL` | — | Identificador do modelo |
| `AI_TIMEOUT_SECONDS` | 20 | Timeout da chamada |
| `AI_TOTAL_TIMEOUT_SECONDS` | 60 | Limite de duração total da triagem |
| `AI_MAX_CALLS_PER_SCAN` | 10 | Orçamento de chamadas por análise |
| `AI_CONCURRENCY` | 2 | Concorrência máxima do cliente |
| `AI_MAX_COMPLETION_TOKENS` | — | Limite opcional de tokens de resposta (até 8192) |
| `AI_REASONING_EFFORT` | — | `none`, `minimal`, `low`, `medium` ou `high` |
| `AI_DISCOVERY` | false | Habilita revisão heurística de funções de risco |

**Sem `VIBECHECK_SMTP_HOST`, o link de recuperação só é impresso no log do servidor.**
Serve para desenvolver; em produção configure o SMTP (só STARTTLS, com validação de certificado).

O Blueprint `render.yaml` conecta o backend ao PostgreSQL pela URL privada do Render
e não configura disco persistente. O banco do plano gratuito expira 30 dias após sua
criação; exporte ou migre os dados antes desse prazo.

## IA opcional

A camada é desativada por padrão e não muda a saída do scanner quando
`AI_ENABLED=false`. Com a chave ligada, triageia achados de regras; `AI_DISCOVERY`
também precisa estar ligado para enviar funções de risco e receber sugestões
separadas. O backend usa o formato OpenAI-compatible com a biblioteca padrão,
sem SDKs de fornecedor ou dependências adicionais. O código é enviado ao
endpoint selecionado somente quando a IA está habilitada.

Os resultados da IA (`aiSummary`, `aiVerdict`, `aiFindings`) e o status de SCA
(`onlineDependencyCheck`) são retornados pela API e exibidos na interface do frontend.
A tela de solicitação e confirmação de recuperação de senha também está conectada ao
frontend via `/#reset_token=...`.

Exemplos **a confirmar** (endpoints e modelos podem mudar; confira a documentação
vigente e os termos do provedor):

| Provedor | `AI_BASE_URL` | `AI_MODEL` ilustrativo |
|---|---|---|
| Gemini OpenAI-compatible | `https://generativelanguage.googleapis.com/v1beta/openai` | `gemini-2.0-flash` |
| OpenRouter | `https://openrouter.ai/api/v1` | `openai/gpt-4o-mini` |
| Ollama local | `http://localhost:11434/v1` | `qwen2.5:3b` |

Defina `AI_API_KEY` com a chave do provedor (para Ollama local, use o valor
esperado pela sua configuração local). Não inclua credenciais na URL. Em planos
gratuitos, o código enviado pode ser usado pelo provedor para treinamento ou
melhoria do serviço; confirme as políticas antes de transmitir código
confidencial e não envie segredos. A camada limita trechos, mascara padrões de
segredo, não registra a chave e mantém os achados de regras no resultado.

Ferramentas manuais, executadas a partir de `backend/`:

```powershell
python scripts/scan_file.py caminho\para\arquivo.py
python scripts/scan_file.py caminho\para\arquivo.py --ai
python scripts/scan_file.py caminho\para\requirements.txt --online-deps
python scripts/scan_repo.py caminho\para\repositorio --online-deps --format json
python scripts/metrics.py
python scripts/metrics.py --ai
```

Se `--ai` for usado sem configuração válida, o script avisa e continua com
regras. As métricas rules-only permanecem disponíveis. Não foram validados
provedores/modelos reais nesta implementação; consulte `../README.md` para
detalhes de privacidade.

## Verificação online de dependências

A checagem SCA online fica desligada por padrão. Ative `VIBECHECK_ONLINE_DEPS=true`
para análises do backend ou use `--online-deps` nos CLIs. Versões fixadas são
consultadas no OSV; PyPI e npm são consultados para confirmar a existência dos
pacotes. Cada requisição tem timeout de 3 segundos, há no máximo cinco requisições
concorrentes por processo e cada arquivo de manifesto verifica até 50 pacotes.
Falhas de rede não interrompem a análise: o resultado indica
“Verificação online indisponível.”. Pacotes acima do limite também são indicados.

**Privacidade:** os nomes dos pacotes são enviados ao registry correspondente
(PyPI ou npm). Para consulta ao OSV, são enviados o ecossistema, nome e versão
fixada. Nenhum trecho do código-fonte é enviado por essa checagem. A análise local
do frontend não faz chamadas externas; os resultados online aparecem somente
nas análises do backend.

## Estrutura

```
app/
  main.py       rotas FastAPI, CORS, limite de corpo, rate limit
  schemas.py    modelos Pydantic (JSON camelCase)
  scanner.py    porte do scanner.ts; regras em rules.json
  rules.json    regras extraídas do TypeScript (mesma regex)
  deps.py       verificações online opcionais via OSV/PyPI/npm
  repo_scan.py  varredura de diretórios e ZIP
  suggested_fixes.py  correções determinísticas conservadoras
  service.py    validação e montagem do resultado da análise
  auth.py       cadastro, login, sessões, recuperação de senha
  security.py   scrypt (hash de senha), tokens
  storage.py    histórico por usuário
  db.py         SQLite
  ratelimit.py  janela deslizante em memória
  mailer.py     SMTP / log
tests/          unittest (roda com pytest)
scripts/generate_golden.mjs   regenera a referência de paridade a partir do frontend
scripts/scan_file.py          varredura local de um arquivo
scripts/scan_repo.py          CLI de repositório, JSON/SARIF e política de saída
```

## Fidelidade com o frontend

`tests/golden/expected.json` guarda a saída do scanner TypeScript para 64 casos
(os exemplos do frontend, casos dos testes dele e casos de borda: CRLF, `package.json`
inválido, caminhos do Windows, acentos…). `tests/test_scanner.py::ParityTests` exige
resultado idêntico no Python. Se alterar regras no frontend, regenere (Node 22.6+):

```bash
node --experimental-strip-types scripts/generate_golden.mjs ../VibeCheck_Lobios-frontend
```

e copie as novas regras para `app/rules.json` (campos `pattern`/`safePattern`).
Em modo local, o frontend aplica as regras estáticas e não consulta a internet;
a checagem online de dependências é um complemento opcional exclusivo do backend.

## Revisão de Pull Requests no GitHub

O workflow raiz `.github/workflows/vibecheck-pr-review.yml` usa este scanner para revisar
linhas adicionadas em Pull Requests e publicar comentários inline. Para ativá-lo,
mantenha o workflow no branch padrão do GitHub. Ele usa `pull_request_target` para
receber permissão de comentar em PRs de forks, mas faz checkout **somente do commit
base** e busca os arquivos alterados pela API; nenhum código do PR é executado.

O bot aceita os formatos cobertos pelo scanner, ignora arquivos acima de 1 MB e
limita a análise a 10 segundos por arquivo. Achados em linhas antigas não são
comentados. O GitHub Actions fornece `GITHUB_TOKEN` automaticamente com permissões
mínimas de leitura do repositório e escrita em comentários de PR. GitLab e Bitbucket
estão disponíveis por templates de CI/CLI; webhooks/apps nativos e comentários inline
nessas plataformas ainda não existem. As sugestões de correção são exibidas para revisão,
não aplicadas automaticamente.

## Segurança: decisões e limites

- **Senhas**: scrypt (N=2¹⁷, r=8, p=1) com salt por senha; parâmetros ficam no hash.
  O custo é aproximadamente 128 MiB por hash; `maxmem` é 192 MiB e operações são
  serializadas por processo.
- **Sessões**: token aleatório de 256 bits; o banco guarda só o SHA-256. Revogáveis (logout e
  redefinição de senha encerram sessões).
- **Login**: mensagem igual para e-mail inexistente e senha errada. Limites de 5 tentativas
  por IP/e-mail e 20 por IP a cada 15 minutos.
- **Recuperação**: resposta idêntica exista a conta ou não; token de uso único, 30 min, no
  fragmento `#` da URL; e-mail enviado após a resposta.
- **Histórico isolado por usuário**; outro usuário recebe 404.
- **Repositórios**: ZIP até `VIBECHECK_MAX_REPO_ZIP_BYTES` (25 MB por padrão), extração
  temporária com limites de segurança e rate limit de 5 análises por usuário/hora.
- **Entradas hostis**: algumas regex herdadas do frontend têm custo polinomial. Medido com
  1 MB hostil: sem proteção, 53 s (regex de IDOR); com linhas truncadas a 1000 caracteres,
  3,7 s no pior caso testado; o orçamento de 10 s é a segunda barreira. Consequência: **achados
  além da coluna 1000 de uma linha não são detectados** (arquivos minificados).
- Limite de corpo (6× o limite de código, por causa de escapes JSON) antes do parsing.

### Limitações conhecidas

- **O histórico guarda trechos do código (evidências, até 500 caracteres por linha)**. Quando
  uma regra acha um segredo fixo, a linha com o segredo fica no banco. O arquivo completo não é
  guardado. Proteja o banco e considere mascarar evidências sensíveis.
- Rate limit **por processo**: com vários workers/instâncias, use Redis ou o limitador do proxy.
  Atrás de proxy, rode o uvicorn com `--proxy-headers` para ver o IP real.
- O cadastro responde 409 para e-mail existente (permite descobrir se um e-mail tem conta).
- Sem verificação de e-mail, MFA, troca de senha logado ou exclusão de conta.
- SQLite atende uma instância; para mais, migre para PostgreSQL.
- As regras são heurísticas por linha: não executam o código nem substituem SAST/DAST/SCA.
