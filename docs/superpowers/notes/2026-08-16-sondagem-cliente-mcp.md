# Sondagem do cliente MCP real (Task 1)

Responde as decisões abertas 2 e 3 da spec (`Mcp-Session-Id` é estável/distinto
por conversa? o cliente aceita propriedades com underscore no schema de uma
tool?). Bloqueia T8 e T15.

**Escopo real desta rodada:** apenas o Step 1 do brief original (escrever e
verificar mecanicamente o proxy de sondagem). Os Steps 2-4 -- rodar contra um
túnel de verdade com um Custom Connector conectado a uma conversa real do
Claude.ai -- exigem uma pessoa fazendo isso fora desta sessão de código, e
**não foram executados aqui**. O que segue é (a) o script pronto para uso,
(b) instruções para quem for rodar os Steps 2-4 depois, (c) a verificação
mecânica feita nesta rodada (prova que o script funciona localmente, sem
cliente real), e (d) a decisão provisória que o controlador já tomou para
não bloquear T8/T15 enquanto a sondagem real não roda.

## O que `scripts/probe_gateway.py` faz

Sobe um servidor FastMCP descartável (`transport="http"`, `stateless_http=False`
de propósito, para não mascarar o comportamento de sessão) com uma única tool,
`probe_echo(mensagem: str, _probe: str = "")`. A cada chamada, grava uma linha
em `logs/probe.jsonl` (relativo ao diretório de trabalho do processo) com:

```json
{"mcp_session_id": ..., "user_agent": ..., "probe_recebido": ..., "mensagem": ...}
```

Não é código de produção -- existe só para observar o que um cliente MCP real
manda pro gateway antes de fixar decisões de design em T8 (schema com
`_stepup_auth`/`_stepup_confirm`) e T15 (binding de transporte via
`Mcp-Session-Id`).

**Nota de implementação:** o campo `mcp_session_id` é lido com
`get_http_headers(include={"mcp-session-id"})`, não `get_http_headers()` sem
argumentos. `fastmcp>=3.4` exclui `mcp-session-id` do retorno por padrão
(é hardcoded em `exclude_headers` -- pensado para não vazar o header em
proxies, não para escondê-lo de quem lê dentro da própria tool). Sem o
`include`, o campo sairia sempre `null` no log, mesmo com o cliente mandando
o header -- verificado tanto lendo o código-fonte da lib quanto rodando o
script antes e depois da correção (ver `tests/test_probe_gateway.py`, que
confirma o valor sendo capturado e estável dentro de uma mesma conexão).

## Como rodar os Steps 2-4 (instruções para quem for executar depois)

1. Subir `scripts/probe_gateway.py` (`PROBE_PORT` se `8010` estiver ocupado) e
   expor a porta por um túnel (ex.: `cloudflared tunnel` ou `ngrok http`,
   igual ao usado pelo `enquire-mcp-gateway`).
2. Conectar a URL pública do túnel como Custom Connector numa conta Claude.ai.
3. Em **duas conversas diferentes**, chamar `probe_echo("a", _probe="x")` três
   vezes em cada uma (6 chamadas no total).
4. Copiar as linhas de `logs/probe.jsonl` geradas nesse processo para uma
   seção de evidência neste arquivo (ou num arquivo de resultado à parte) e
   responder, com essas linhas como prova:
   - `Mcp-Session-Id` está presente? É estável entre as 3 chamadas da mesma
     conversa? É diferente entre as duas conversas?
   - `_probe` chegou com `"x"`, ou o cliente removeu a propriedade por causa
     do underscore no nome?
   - `stateless_http=False` sobreviveu ao handshake inicial do Custom
     Connector, ou reproduziu o `400 → 200` que o README do
     `mcp-oauth-gateway` documenta como conhecido?
5. Atualizar a seção **Decisão** abaixo trocando "provisória" por definitiva,
   e ajustar T8/T15 se o achado real divergir do assumido aqui.

## Verificação mecânica (feita nesta rodada, sem cliente real)

`scripts/probe_gateway.py` foi verificado localmente: sobe via HTTP de
verdade, aceita chamadas de um cliente MCP real (`fastmcp.Client` +
`StreamableHttpTransport`) e grava `logs/probe.jsonl` com os 4 campos
esperados -- incluindo `mcp_session_id` capturado de verdade (não `null`) e
estável entre chamadas dentro da mesma conexão. Testes em
`tests/test_probe_gateway.py`:

- `test_probe_echo_grava_log_com_campos_esperados` -- os 4 campos aparecem,
  com os valores certos, e `mcp_session_id` é uma string não-vazia.
- `test_probe_echo_grava_uma_linha_por_chamada` -- log é append-only.
- `test_probe_echo_mesma_conexao_mesmo_mcp_session_id` -- duas chamadas na
  mesma conexão MCP logam o **mesmo** `Mcp-Session-Id`, confirmando a
  metade "estável dentro de uma sessão" da pergunta que a Task 1 existe
  para responder localmente. A outra metade -- se é **distinto entre
  conversas diferentes** de um cliente real como o Claude.ai -- só um
  cliente real responde; é o que os Steps 2-4 acima existem para checar.

Todos os 3 testes passam (`uv run pytest tests/test_probe_gateway.py -v`).

## Decisão (provisória)

Estas são as duas premissas de trabalho já ratificadas pelo controlador desta
rodada. Não foram re-questionadas nem alteradas aqui -- ficam valendo até que
os Steps 2-4 rodem de verdade.

- **`Mcp-Session-Id` estabilidade**: assumida como **NÃO garantida**. Sem
  impacto no design (`sessions.py` da Task 7 já trata o binding de transporte
  como best-effort independentemente disso).
- **Campos `_stepup_auth`/`_stepup_confirm` no schema**: assumidos como
  **aceitos pelo cliente** (literal do design da Task 8). Se a verificação
  real (Task 20) mostrar rejeição, o fallback é renomear para um objeto
  aninhado -- mudança localizada a `schema.py` e `middleware.py`.

A verificação real dessas duas premissas fica **deferida ao roteiro manual
e2e da Task 20** (`tests/integration/test_e2e_manual.md`) -- os passos 3 e 7
de lá já cobrem exatamente esta pergunta: o passo 3 exercita uma tool call
real do Custom Connector contra o gateway (schema `_stepup_*` em produção), e
o passo 7 ("abrir uma segunda conversa... **Este é o teste do requisito
central**") exercita diretamente se o escopo por conversa se sustenta sem
depender de `Mcp-Session-Id` ser estável/distinto.

Se, quando a Task 20 rodar, o achado divergir do assumido aqui, os dois
fallbacks já estão desenhados nos briefs de T8 e T15 e devem ser aplicados
então -- não há necessidade de re-planejar, só de executar o caminho
alternativo já previsto.
