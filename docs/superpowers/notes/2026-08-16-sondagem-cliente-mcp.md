# Sondagem do cliente MCP real (Task 1)

Responde as decisões abertas 2 e 3 da spec (`Mcp-Session-Id` é estável/distinto
por conversa? o cliente aceita propriedades com underscore no schema de uma
tool?). Bloqueia T8 e T15.

**Escopo real desta rodada:** apenas o Step 1 do brief original (escrever e
verificar mecanicamente o proxy de sondagem). Os Steps 2-4 -- rodar contra um
túnel de verdade com um Custom Connector conectado a uma conversa real do
Claude.ai -- exigem uma pessoa fazendo isso fora desta sessão de código, e
**não foram executados aqui**. O que segue é (a) o script pronto para uso,
(b) instruções para quem for rodar os Steps 2-4 depois, (c) um achado da
verificação mecânica que muda como esse alguém deve interpretar o log, e
(d) a decisão provisória que o controlador já tomou para não bloquear T8/T15
enquanto a sondagem real não roda.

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

## Achado da verificação mecânica (feita nesta rodada, sem cliente real)

`scripts/probe_gateway.py` foi verificado localmente: sobe via HTTP de
verdade, aceita chamadas de um cliente MCP real (`fastmcp.Client` +
`StreamableHttpTransport`) e grava `logs/probe.jsonl` com os 4 campos
esperados. Testes em `tests/test_probe_gateway.py`
(`test_probe_echo_grava_log_com_campos_esperados`,
`test_probe_echo_grava_uma_linha_por_chamada`), passando.

Um achado da própria mecânica do script, **não** do comportamento do cliente
real, mas relevante para quem for rodar os Steps 2-4:

- `fastmcp>=3.4` (versão instalada: 3.4.7): `get_http_headers()` **exclui
  `mcp-session-id` por padrão** da lista de headers que devolve, mesmo quando
  o header está de fato presente na requisição HTTP. Confirmado de duas
  formas: (1) leitura do código-fonte de `fastmcp.server.dependencies.
  get_http_headers` -- `mcp-session-id` está hardcoded no `exclude_headers`
  usado quando `include_all=False` (o padrão, e o que o script usa); (2)
  `curl` bruto contra um `probe_gateway.py` rodando localmente confirma que o
  servidor **manda** o header `mcp-session-id` na resposta do `initialize`
  (ex.: `mcp-session-id: 08477f0bf1d64be4af98e378a5432fbd`), mas uma chamada
  de tool completa via cliente MCP real registra `"mcp_session_id": null` no
  log mesmo assim.
- Ou seja: **como o script está escrito agora, `mcp_session_id` vai sair
  sempre `null` no log**, independentemente do que o cliente real mandar.
  Isso não é evidência de que o `Mcp-Session-Id` está ausente -- é a própria
  lib filtrando antes do script ver o header.
- Por instrução do controlador desta rodada, o script foi mantido **exatamente
  como especificado no brief** (não foi corrigido aqui). Quem for rodar os
  Steps 2-4 precisa primeiro trocar a linha
  `headers = dict(get_http_headers() or {})` por
  `headers = dict(get_http_headers(include={"mcp-session-id"}) or {})`
  (ou `include_all=True`) em `scripts/probe_gateway.py` -- senão a sondagem
  real vai "confirmar" que o `Mcp-Session-Id` está sempre ausente por um
  motivo errado, e a decisão 2 da spec sai invalidada por um bug de
  configuração, não por um dado real sobre o cliente.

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
