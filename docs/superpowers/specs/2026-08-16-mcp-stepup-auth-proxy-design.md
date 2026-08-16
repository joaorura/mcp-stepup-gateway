# Design: middleware proxy MCP com autenticação em nível de uso

Data: 2026-08-16
Status: aprovado para planejamento
Projeto: `mcp-stepup-gateway`

---

## 0. Resumo executivo

Um middleware genérico, encaixável em qualquer proxy FastMCP, que adiciona
**autenticação em nível de uso** (por tool call) a um servidor MCP que não tem
nenhuma. Ele resolve dois problemas que a autenticação de conexão não resolve:

1. **Quem está do outro lado agora?** Uma conta Claude compartilhada entrega o
   mesmo token OAuth para pessoas diferentes. A identidade da conexão não é
   identidade do usuário.
2. **A chamada é intencional?** Depois que a sessão está destravada, conteúdo
   malicioso lido pelo próprio MCP (prompt injection) chama ferramentas com a
   identidade legítima, dentro da janela legítima.

São ataques diferentes e recebem defesas diferentes:

| Ataque | Defesa | Onde vive |
|---|---|---|
| Pessoa B, mesma conta Claude, outra conversa | Handle de capacidade com escopo de conversa | `StepUpMiddleware` + `auth-service` |
| Prompt injection dentro da sessão legítima | Confirmação transacional out-of-band com digest dos argumentos | `auth-service` + UI web |

Fator de autenticação: **passkey (WebAuthn) apenas**. Sem senha, sem TOTP.

---

## 1. Requisitos

### 1.1 Funcionais

- **RF-1** Middleware encaixável (`fastmcp.server.middleware.Middleware`) em um
  proxy FastMCP existente, sem que o proxy precise saber qual MCP está atrás.
- **RF-2** Política declarativa em YAML: padrões de nome de tool → nível de auth
  exigido. Trocar o MCP protegido é editar o YAML, não o código.
- **RF-3** Três níveis: L0 (livre), L1 (sessão destravada), L2 (confirmação
  transacional por chamada).
- **RF-4** O middleware injeta tools próprias no servidor: `auth_status`,
  `auth_unlock`, `auth_check`. Nomes configuráveis (prefixo) para não colidir
  com o upstream.
- **RF-5** Resposta estruturada e acionável quando falta auth — nunca um erro
  opaco. O agente precisa saber o que fazer em seguida.
- **RF-6** Serviço de autenticação com UI web mínima: registro de passkey,
  destrave, confirmação transacional, revogação.
- **RF-7** Log de auditoria append-only, sem segredos e sem conteúdo.
- **RF-8** Roda em Docker; sobe sozinho no logon do Windows.

### 1.2 De segurança

- **RS-1** A LLM nunca recebe credencial: nem chave privada, nem chave pública
  registrada, nem qualquer material de autenticação. Ela recebe no máximo um
  **handle de capacidade** de vida curta, que não é credencial de identidade.
- **RS-2** Nenhuma credencial em `.mcp.json`, `claude_desktop_config.json`, ou
  variável de ambiente do cliente MCP.
- **RS-3** Toda sessão expira: TTL absoluto **e** idle timeout.
- **RS-4** Operações L2 exigem confirmação humana out-of-band **vinculada aos
  argumentos exatos** da chamada. Confirmar `read_note("x")` não pode autorizar
  `read_secret("github")`.
- **RS-5** Challenges são single-use, CSPRNG de 256 bits, expiram em ≤ 120s.
- **RS-6** Nenhum segredo, conteúdo de nota, query em claro, ou handle completo
  aparece em log.
- **RS-7** Nenhum protocolo criptográfico próprio. WebAuthn (W3C), HMAC-SHA256,
  `secrets.token_urlsafe`, `hmac.compare_digest`.
- **RS-8** A LLM está **fora** do perímetro de confiança. Toda decisão de
  autorização é tomada pelo `auth-service`; o middleware apenas a aplica.

### 1.3 Não-requisitos (explicitamente fora de escopo)

- Multi-usuário. O sistema tem **um** principal humano. Múltiplas passkeys
  registradas são do mesmo dono (celular, gerenciador, backup).
- Windows Hello / TPM / DPAPI / Credential Manager. O MCP é remoto-only; não há
  processo local no perímetro. *(Descartado após decisão de alcance.)*
- Recuperação de senha. Não há senha.
- Federação / OIDC próprio. O OAuth Google existente já cobre a camada de
  conexão.

---

## 2. Threat model

Notação: **I**=impacto, **P**=probabilidade, **RR**=risco residual.

### A1 — Pessoa B usando a mesma conta Claude *(ameaça dominante)*

- **Ameaça:** B abre uma conversa nova, o connector já está autenticado com o
  mesmo token Google, B pede "abra o vault".
- **I:** alto (leitura integral do vault). **P:** alta — é o caso de uso normal
  da conta compartilhada, não requer intenção maliciosa.
- **Mitigação:** o unlock produz um handle que existe **apenas no contexto da
  conversa onde nasceu**. A conversa de B não tem o handle. Sem handle, todas as
  tools L1+ respondem `AUTH_REQUIRED`, e o destrave exige um toque na passkey
  que só o dono tem.
- **RR:** B pode iniciar o fluxo de unlock e ver a URL de auth, mas não completa
  o WebAuthn. **Se B tiver acesso físico ao dispositivo com a passkey, o sistema
  falha** — isso está fora do que qualquer desenho aqui resolve.

### A2 — Outra pessoa no mesmo PC

- **I:** baixo. **P:** baixa.
- **Mitigação:** não há estado de auth no host. O MCP é remoto; o único artefato
  local é o `.env` do Docker (que contém o bearer do backend, não credencial de
  usuário).
- **RR:** desprezível para o objetivo declarado. *Reduzido a quase nada pela
  decisão de alcance remoto-only.*

### A3 — Malware local

- **I:** crítico. **P:** baixa.
- **Mitigação:** fora de escopo por construção. Malware com acesso ao browser do
  dono pode acionar a passkey num prompt de UV que o usuário aprove por engano.
- **RR:** **alto e aceito.** Passkey com user verification exige interação
  humana, o que eleva o custo, mas não impede um ataque de clickjacking bem
  feito. Mitigação parcial: a tela de confirmação mostra a operação em texto
  grande e sem ambiguidade; headers `X-Frame-Options: DENY` impedem
  enquadramento.

### A4 — Prompt injection chamando tools do vault *(segunda ameaça mais grave)*

- **Ameaça:** uma nota, página web ou documento contém instruções que fazem o
  Claude chamar `vault_export` ou exfiltrar segredos.
- **I:** crítico. **P:** **alta** — o MCP protegido lê conteúdo arbitrário; esse
  é literalmente o trabalho dele.
- **Mitigação:** confirmação transacional L2 com digest dos argumentos. A
  injeção consegue *disparar* a chamada, mas ela para numa tela que mostra ao
  humano exatamente qual operação e quais argumentos. Adicionalmente: resultados
  L1 são embrulhados com marcador de conteúdo não-confiável; rate limit por
  janela em tools L1.
- **RR:** médio para L1 (a injeção pode ler e a leitura entra no contexto do
  Claude, de onde pode ser exfiltrada por outros canais). **Isto é aceito
  conscientemente** — a alternativa seria exigir confirmação em toda leitura, o
  que torna o sistema inutilizável.

### A5 — Site malicioso atacando o auth-service

- **Ameaça:** CSRF / requisições cross-origin contra os endpoints de auth.
- **I:** alto. **P:** média.
- **Mitigação:** WebAuthn é imune a phishing por construção (a assinatura inclui
  a origem e o RP ID; uma origem falsa produz assinatura inválida). Além disso:
  cookies `SameSite=Strict; HttpOnly; Secure`, CSRF token por formulário,
  `Origin`/`Sec-Fetch-Site` verificados server-side, CSP restritiva, CORS
  desligado.
- **RR:** baixo.

### A6 — Roubo do handle de sessão

- **Ameaça:** o handle vaza (do contexto do Claude, de um log, de uma injeção
  que o exfiltra).
- **I:** médio — vale **apenas L1**, por design.
- **P:** média.
- **Mitigação:** TTL absoluto 15 min + idle 5 min; armazenado no servidor apenas
  como SHA-256; vinculado à identidade OAuth e, quando disponível, ao
  `Mcp-Session-Id`; revogável em um clique na UI; nunca autoriza L2.
- **RR:** baixo-médio, e limitado por desenho. *Esta é a razão pela qual o handle
  visível para a LLM é aceitável.*

### A7 — Replay de challenge

- **I:** alto. **P:** baixa.
- **Mitigação:** challenge é single-use (marcado `used_at` numa transação
  atômica), expira em ≤ 120s, 256 bits de CSPRNG, e o WebAuthn já carrega
  proteção de replay própria (challenge assinado + `signCount` monotônico).
- **RR:** baixo.

### A8 — Comprometimento do histórico da conversa do Claude

- **Ameaça:** alguém lê a conversa antiga e recupera handles.
- **I:** baixo. **P:** média (a conta é compartilhada — B pode abrir a conversa
  de A!).
- **Mitigação:** **este é o furo real do modelo de handle.** Se B abrir a
  *mesma* conversa que A destravou, B herda o handle. Mitigação: TTL curto, idle
  timeout, e — quando o cliente fornecer `Mcp-Session-Id` estável — binding
  adicional ao transporte. L2 permanece inatingível para B em qualquer caso.
- **RR:** **médio e explicitamente aceito.** Documentado como limitação
  conhecida: *o requisito "Pessoa B não pode, de jeito nenhum" é satisfeito para
  conversas distintas e para todas as operações L2; não é satisfeito para B
  abrindo a mesma conversa dentro da janela de 15 minutos.*

### Cobertura STRIDE

| | Controle principal |
|---|---|
| **S**poofing | WebAuthn com user verification; OAuth Google na borda |
| **T**ampering | `args_digest` (HMAC-SHA256) liga a confirmação à chamada exata |
| **R**epudiation | Audit log append-only com `credential_id` e `challenge_id` |
| **I**nfo disclosure | Níveis L1/L2; sem conteúdo em log; handle só vale L1 |
| **D**oS | Rate limit por IP e por identidade; challenges expiram sozinhos |
| **E**levation | L2 nunca é alcançável por handle; exige assinatura fresca |

---

## 3. Avaliação crítica de "senha + TOTP"

A hipótese inicial funciona, mas é dominada por passkey em todos os eixos que
importam neste projeto.

**Vantagens reais:** funciona em qualquer browser/dispositivo, sem dependência de
suporte a WebAuthn; o usuário já conhece o fluxo; bibliotecas maduras.

**Limitações e riscos:**

- **Phishable.** A página de auth é pública. Um atacante que replique
  `auth.seu-dominio` colhe senha + código e faz replay dentro de 30s. WebAuthn é
  imune a isto por construção — a assinatura inclui a origem.
- **Obriga a guardar segredos de verdade.** O seed TOTP é material simétrico:
  precisa de criptografia em repouso, de uma chave para essa criptografia, de um
  lugar para essa chave, de rotação, e de um plano para quando vazar. A senha
  precisa de Argon2id, salt, pepper, e o pepper tem o mesmo problema de custódia.
  **Passkey não guarda segredo nenhum no servidor** — só chave pública, que pode
  ser lida por qualquer um sem consequência.
- **Arrasta um subsistema inteiro de defesa contra brute force**: rate limit,
  delays progressivos, lockout, e o próprio lockout vira vetor de DoS.
- **Recuperação é o elo mais fraco.** "Esqueci a senha" é, historicamente, o
  bypass mais explorado de qualquer MFA. Não ter senha remove o vetor.
- **Janela de replay do TOTP.** Aceitar ±1 janela para tolerância de clock
  significa 90 segundos em que um código capturado é válido. Exige uma tabela de
  códigos já usados, com limpeza.

**Veredito:** senha + TOTP adicionaria ~4 subsistemas de segurança (hashing,
custódia de seed, anti-brute-force, recuperação) para entregar um fator mais
fraco. Descartado.

---

## 4. Comparação de métodos

| Método | Phishing | Segredo no servidor | Resiste à Pessoa B | Custo de implementação | Dependências | Veredito |
|---|---|---|---|---|---|---|
| Só senha | ❌ vulnerável | Hash Argon2id + pepper | ❌ (senha pode ser vista/compartilhada) | Médio | — | Rejeitado |
| Só TOTP | ❌ vulnerável | Seed simétrico cifrado | ⚠️ (B pode ver a tela) | Médio | App no celular | Rejeitado |
| Senha + TOTP | ❌ vulnerável | Ambos | ✅ | **Alto** | App no celular | Rejeitado — dominado |
| **Passkey (WebAuthn)** | ✅ **imune** | **Só chave pública** | ✅ | **Baixo** | Browser moderno + HTTPS estável | ✅ **Escolhido** |
| Windows Hello | ✅ imune | Chave pública | ❌ *B pode ter biometria no mesmo PC* | Médio | Host local | N/A — remoto-only |
| FIDO2 / YubiKey | ✅ imune | Chave pública | ✅ **o mais forte** | Baixo | Chave física por perto | Suportado (é WebAuthn); não exigido |
| OIDC (IdP próprio) | Depende do IdP | Delegado | ✅ | Alto | IdP para manter | Rejeitado — infra desnecessária |

Nota: **FIDO2/YubiKey e passkey de celular são o mesmo protocolo.** Registrar
uma YubiKey depois é adicionar uma credencial, não mudar o design.

---

## 5. Arquitetura recomendada

### 5.1 Decisão central: um processo de proxy, não dois

O `StepUpMiddleware` é adicionado à **mesma** instância FastMCP que já faz o
OAuth Google, e não como um segundo proxy encadeado. Encadear dois proxies
FastMCP funcionaria, mas custa um hop de rede e uma serialização MCP inteira por
chamada, sem ganho de isolamento real — os dois rodariam no mesmo compose, na
mesma rede, sob a mesma confiança.

```python
mcp = create_proxy(
    backend,
    auth=GoogleProvider(...),
    middleware=[
        AllowlistMiddleware(audit),   # já existe
        StepUpMiddleware(policy, authsvc_client, audit),  # novo
    ],
)
```

O middleware continua **genérico**: nada nele sabe o que é um vault.

### 5.2 Decisão: o estado vive no `auth-service`, não no gateway

O gateway não abre banco, não guarda sessão, não valida assinatura. Ele pergunta
ao `auth-service` por HTTP na rede interna do compose. Três razões:

1. **Testabilidade.** O `auth-service` é testável sem MCP nenhum; o middleware é
   testável com um cliente fake.
2. **Concorrência.** Um único escritor no SQLite. Dois containers escrevendo o
   mesmo arquivo é uma classe de bug que não vale a pena ter.
3. **Superfície.** Se o gateway for comprometido, ele não tem as chaves públicas
   nem o histórico — só consegue perguntar.

SQLite (WAL) em vez de Redis: o volume de dados é minúsculo, precisa de
durabilidade (audit log), e Redis seria um container a mais para nada. *Evitar
infra desnecessária, conforme pedido.*

### 5.3 Componentes

| Unidade | Responsabilidade única | Depende de |
|---|---|---|
| `stepup/policy.py` | Mapear nome de tool → nível exigido | nada (função pura) |
| `stepup/middleware.py` | Interceptar chamada, aplicar veredito | policy, client |
| `stepup/client.py` | Falar HTTP com o auth-service | httpx |
| `stepup/tools.py` | Expor `auth_status`/`auth_unlock`/`auth_check` | client |
| `authsvc/webauthn.py` | Registro e verificação de asserção | `webauthn` (py_webauthn) |
| `authsvc/sessions.py` | Ciclo de vida do handle | store |
| `authsvc/challenges.py` | Emissão e consumo single-use | store |
| `authsvc/store.py` | Persistência SQLite | sqlite3 |
| `authsvc/api.py` | Endpoints HTTP | os acima |
| `web/` | 3 telas HTML+JS | navigator.credentials |

Cada uma é entendível sem ler as internas das outras.

---

## 6. Diagrama

```mermaid
flowchart TB
    subgraph internet["Internet"]
        claude["Claude.ai / Custom Connector<br/>(conta compartilhada)"]
        browser["Browser do dono<br/>+ passkey"]
    end

    subgraph tunnel["Túnel no host Windows"]
        tun["Tailscale Funnel / Cloudflare Tunnel"]
    end

    subgraph docker["Docker Compose"]
        gw["gateway<br/>FastMCP proxy<br/>GoogleProvider + Allowlist + StepUpMiddleware"]
        auth["auth-service<br/>FastAPI + WebAuthn + UI"]
        db[("SQLite WAL<br/>credenciais · sessões<br/>challenges · audit")]
        be["backend<br/>enquire-mcp (vault)"]
    end

    claude -->|"HTTPS · MCP"| tun
    browser -->|"HTTPS · UI de auth"| tun
    tun --> gw
    tun --> auth
    gw -->|"HTTP interno<br/>verify / challenge"| auth
    auth --- db
    gw -->|"Streamable HTTP + bearer"| be

    style gw fill:#1f6feb,color:#fff
    style auth fill:#8250df,color:#fff
    style claude fill:#6e7781,color:#fff
```

Fronteira de confiança: **tudo à esquerda de `gw` é não-confiável, incluindo o
Claude.** As decisões de autorização acontecem em `auth`, nunca no cliente.

---

## 7. Fluxo de login (destrave, L0 → L1)

```mermaid
sequenceDiagram
    participant U as Usuário (browser)
    participant C as Claude
    participant G as gateway (StepUpMiddleware)
    participant A as auth-service

    C->>G: tools/call vault_search{...}
    G->>G: policy → L1; handle ausente
    G->>A: POST /challenges {type: unlock, mcp_session_id?}
    A-->>G: {challenge_id, url, expires_in: 120}
    G-->>C: AUTH_REQUIRED + url + challenge_id<br/>(instrução: peça ao humano para abrir a URL)
    Note over C: Claude mostra a URL. Não vê credencial nenhuma.

    U->>A: GET /unlock?c=challenge_id
    A-->>U: página + WebAuthn options (challenge 32B)
    U->>U: navigator.credentials.get() → toque na passkey
    U->>A: POST /unlock/verify {assertion, csrf}
    A->>A: verifica origem, RP ID, UV=true, signCount↑<br/>marca challenge used_at (atômico)
    A->>A: cria sessão; guarda SHA-256(handle)
    A-->>U: "Vault destravado por 15 min" (handle NÃO aparece aqui)

    C->>G: auth_check{challenge_id}
    G->>A: GET /challenges/{id}/result
    A-->>G: {status: confirmed, handle: "vh_..."}  (single-use)
    G-->>C: {authenticated: true, auth_handle: "vh_..."}
    Note over C: a partir daqui o Claude envia _stepup_auth em cada chamada L1
```

**Por que o handle sai pelo `auth_check` e não pela tela:** o humano nunca deve
copiar e colar nada. O handle é entregue programaticamente, uma única vez, ao
canal MCP que criou o challenge.

---

## 8. Fluxo de acesso ao Vault

### 8.1 Chamada L1 (leitura) com handle válido

```mermaid
sequenceDiagram
    participant C as Claude
    participant G as gateway
    participant A as auth-service
    participant B as backend (enquire-mcp)

    C->>G: tools/call vault_search{query, _stepup_auth: "vh_..."}
    G->>A: POST /sessions/verify {handle, tool, mcp_session_id?}
    A->>A: SHA-256 → busca; checa TTL abs, idle,<br/>identidade OAuth, binding de transporte
    A->>A: atualiza last_seen
    A-->>G: {valid: true, level: 1}
    G->>G: remove _stepup_auth dos args
    G->>B: tools/call vault_search{query}
    B-->>G: resultados
    G-->>C: resultados, embrulhados em marcador de<br/>conteúdo não-confiável
```

### 8.2 Chamada L2 (segredo / escrita / delete / export)

```mermaid
sequenceDiagram
    participant U as Usuário (browser)
    participant C as Claude
    participant G as gateway
    participant A as auth-service
    participant B as backend

    C->>G: tools/call vault_read_secret{id: "github-api", _stepup_auth}
    G->>G: policy → L2. Handle sozinho NUNCA basta.
    G->>A: POST /challenges {type: confirm, tool, args_digest, handle}
    A-->>G: {challenge_id, url, expires_in: 90}
    G-->>C: CONFIRMATION_REQUIRED + url + challenge_id

    U->>A: GET /confirm?c=challenge_id
    A-->>U: "Autorizar vault_read_secret(id='github-api')?"<br/>operação e argumentos em texto claro
    U->>U: toque na passkey (UV obrigatório)
    U->>A: POST /confirm/verify
    A->>A: valida asserção; marca used_at;<br/>emite confirmation_token ligado ao args_digest

    C->>G: auth_check{challenge_id}
    G->>A: GET /challenges/{id}/result
    A-->>G: {status: confirmed, confirmation_token}
    G-->>C: {confirmed: true, confirmation_token}

    C->>G: tools/call vault_read_secret{id: "github-api",<br/>_stepup_auth, _stepup_confirm: token}
    G->>A: POST /confirmations/consume {token, args_digest}
    A->>A: digest bate? token não usado? → consome
    A-->>G: {ok: true}
    G->>B: tools/call vault_read_secret{id: "github-api"}
    B-->>G: segredo
    G-->>C: segredo
```

**O `args_digest` é o coração do controle anti-injeção.** Ele é
`HMAC-SHA256(server_key, tool_name || canonical_json(args_sem_campos_stepup))`.
Se a injeção fizer o Claude confirmar uma operação inócua e depois executar
outra, o digest não bate e o consumo falha. A tela de confirmação mostra
exatamente os argumentos que estão no digest — não uma paráfrase gerada pela LLM.

---

## 9. Modelo de sessão

### 9.1 Campos

| Campo | Tipo | Notas |
|---|---|---|
| `handle_sha256` | BLOB (32) | **PK.** O handle em claro nunca é persistido |
| `credential_id` | TEXT | Qual passkey destravou |
| `oauth_subject` | TEXT | `sub` do Google; vincula à conexão |
| `mcp_session_id` | TEXT NULL | Binding de transporte, quando disponível |
| `created_at` | INTEGER | epoch |
| `absolute_expires_at` | INTEGER | `created_at + 900` |
| `idle_expires_at` | INTEGER | recalculado a cada uso: `now + 300` |
| `revoked_at` | INTEGER NULL | revogação explícita |
| `auth_level` | INTEGER | sempre `1`. L2 não é estado de sessão |

### 9.2 TTLs

- **Absoluto: 15 min.** Não renovável. Ao expirar, novo toque na passkey.
- **Idle: 5 min.** Renovado a cada chamada válida, nunca além do absoluto.
- **Challenge de unlock: 120s.** **Challenge de confirmação: 90s.**
- **`confirmation_token`: 60s** e single-use.

### 9.3 Armazenamento: server-side, não JWT

JWT seria autocontido e não exigiria consulta — e é exatamente por isso que está
errado aqui. Um JWT válido não pode ser revogado antes de expirar; a revogação
em um clique é um requisito. Além disso o handle precisa ser opaco: um JWT
carrega claims legíveis para dentro do contexto da LLM.

### 9.4 Invalidação

Uma sessão morre por: expiração absoluta, idle timeout, revogação na UI
("revogar todas as sessões"), mudança de `oauth_subject`, incompatibilidade de
`mcp_session_id` quando o binding está ativo, ou restart do `auth-service` com
`SESSION_PURGE_ON_START=true` (padrão **true**).

### 9.5 Rotação de handle: rejeitada

Rotação a cada uso (padrão refresh-token) detectaria roubo, mas o Claude emite
tool calls em paralelo; duas chamadas concorrentes com o mesmo handle
disparariam o detector de reuso e revogariam a sessão do dono. TTL curto entrega
a maior parte do benefício sem esse modo de falha.

---

## 10. Step-up authentication

L2 **não é um estado de sessão** ("autenticou nos últimos 60s"). É uma
**autorização por operação**. A diferença importa: a formulação por janela de
tempo é vulnerável a prompt injection, porque a injeção só precisa esperar você
autenticar e disparar dentro da janela. A formulação por operação exige um toque
humano **para aquela chamada específica**, com aqueles argumentos.

Esta é a correção mais importante em relação à proposta original (seção 7 do
prompt de origem, "reautenticação recente ≤ 60s").

---

## 11. Device trust: não haverá

Descartado. Sem TPM/DPAPI (remoto-only), "confiar neste dispositivo" degenera em
um cookie de longa duração — precisamente o `remember_me=true` que o requisito
proíbe. Pior: como a ameaça principal é alguém com acesso à mesma conta e
possivelmente ao mesmo browser, um cookie persistente ataca diretamente o
requisito central.

O custo de não ter: um toque na passkey a cada 15 min de uso ativo. Passkey de
celular ou de gerenciador leva ~2 segundos. **Aceitável.**

---

## 12. Integração MCP

### 12.1 Contrato de resposta quando falta auth

Retornado como conteúdo de tool bem-sucedido — **não** como erro de protocolo.
Erros MCP são frequentemente engolidos ou reformulados pelo cliente; conteúdo
estruturado com instrução em linguagem natural sobrevive e orienta o agente.

```json
{
  "status": "AUTH_REQUIRED",
  "reason": "no_session",
  "challenge_id": "c_7f3a...",
  "auth_url": "https://auth.exemplo.net/unlock?c=c_7f3a...",
  "expires_in": 120,
  "next_step": "auth_check",
  "instructions": "Mostre a URL ao usuário e peça que ele a abra e aprove com a passkey. Não peça senha nem código a ele. Depois chame auth_check com este challenge_id."
}
```

Para L2, `status` vira `CONFIRMATION_REQUIRED` e o payload inclui `tool` e
`args_preview` — para o Claude poder explicar ao humano o que está sendo pedido.

### 12.2 Tools injetadas

| Tool | Nível | Retorna |
|---|---|---|
| `<prefix>_auth_status` | L0 | Se há sessão viva para este handle, quanto falta |
| `<prefix>_auth_unlock` | L0 | Cria challenge, devolve URL |
| `<prefix>_auth_check` | L0 | Consulta challenge; entrega handle/token uma vez |

`<prefix>` vem do YAML (`vault` por padrão).

### 12.3 Transporte do handle

O middleware reescreve o schema de cada tool protegida adicionando
`_stepup_auth` (string, obrigatório em L1+) e `_stepup_confirm` (string, L2).
São removidos dos argumentos antes de repassar ao upstream, que nunca os vê.

*Risco conhecido:* alguns clientes MCP validam schemas de forma estrita ou
escondem propriedades com prefixo `_`. Verificado na Fase 0.

### 12.4 Compatibilidade

Nada aqui é específico do Claude. Qualquer cliente MCP que saiba chamar tools e
mostrar texto ao usuário funciona: Claude Desktop, Claude Code, Codex, OpenCode.
A segurança inteira vive no gateway e no auth-service.

---

## 13. Política de autorização

`policy.yaml`, casado por glob na ordem de declaração; primeira regra que casa
vence; default é **deny-by-default para L2** (desconhecido → L1 é inseguro).

```yaml
prefix: vault
default_level: 2          # tool desconhecida cai no nível mais restritivo
rules:
  - { match: "vault_status",   level: 0 }
  - { match: "*_search",       level: 1 }
  - { match: "*_list*",        level: 1 }
  - { match: "*_read_note",    level: 1 }
  - { match: "*_read_secret",  level: 2 }
  - { match: "*_get_api_key",  level: 2 }
  - { match: "*_export",       level: 2 }
  - { match: "*_write*",       level: 2 }
  - { match: "*_delete*",      level: 2 }
rate_limits:
  level_1: { calls: 60, window_s: 300 }
```

Aplicado ao `enquire-mcp` real (com `--enable-write` ligado no override):

| Tool | Nível | Confirmação humana | Reautenticação |
|---|---|---|---|
| `vault_status` | L0 | não | não |
| `obsidian_search` | L1 | não | passkey se sessão expirada |
| `obsidian_list_notes` | L1 | não | idem |
| `obsidian_read_note` | L1 | não | idem |
| `obsidian_write_note` | **L2** | **sim, com args** | toque por chamada |
| `obsidian_delete*` | **L2** | **sim, com args** | toque por chamada |
| qualquer tool não mapeada | **L2** | **sim** | toque por chamada |

---

## 14. Proteção contra prompt injection

1. **Confirmação transacional com `args_digest`** *(controle principal)* — §8.2.
2. **Deny-by-default.** Tool nova no upstream entra como L2 até ser classificada.
3. **Embrulho de conteúdo não-confiável.** Resultados L1 voltam entre marcadores
   explícitos declarando que o conteúdo é dado, não instrução.
4. **Rate limit em L1.** Uma varredura sistemática do vault ("liste tudo, leia
   tudo") bate no limite e é registrada como anomalia.
5. **Handle nunca eleva.** Mesmo com o handle exfiltrado, L2 continua exigindo
   uma assinatura fresca.
6. **A tela de confirmação não é escrita pela LLM.** Ela renderiza os argumentos
   que o `auth-service` recebeu, do lado do servidor. A LLM não controla o texto
   que o humano lê ao aprovar.
7. **Alerta de anomalia.** Uma confirmação L2 negada pelo humano marca a sessão
   como suspeita e exige novo unlock.

Limitação honesta: nada disso impede que dados já lidos em L1 sejam exfiltrados
pelo Claude por outro canal. Contenção, não eliminação. *(Ver A4.)*

---

## 15. API proposta (`auth-service`)

Interno (só rede do compose, exige `X-Gateway-Key`):

| Método | Rota | Uso |
|---|---|---|
| `POST` | `/internal/challenges` | Cria challenge de unlock ou confirm |
| `GET` | `/internal/challenges/{id}/result` | Entrega handle/token uma única vez |
| `POST` | `/internal/sessions/verify` | Valida handle para uma tool |
| `POST` | `/internal/confirmations/consume` | Consome token conferindo o digest |

Público (pelo túnel, para o browser):

| Método | Rota | Uso |
|---|---|---|
| `GET` | `/unlock?c=` | Tela de destrave |
| `POST` | `/unlock/verify` | Verifica asserção WebAuthn |
| `GET` | `/confirm?c=` | Tela de confirmação transacional |
| `POST` | `/confirm/verify` | Verifica asserção da confirmação |
| `GET` | `/register` | Registro de passkey (protegido por bootstrap token) |
| `POST` | `/register/verify` | Conclui registro |
| `GET` | `/sessions` | Lista sessões vivas |
| `POST` | `/sessions/revoke-all` | Revoga tudo |
| `GET` | `/healthz` | Liveness |

Exemplo:

```http
POST /internal/sessions/verify
X-Gateway-Key: <shared secret do compose>

{"handle": "vh_...", "tool": "obsidian_search", "mcp_session_id": null}
```

```json
{"valid": true, "level": 1, "expires_in": 512, "credential_id": "AbC..."}
```

---

## 16. Estrutura do projeto

```
mcp-stepup-gateway/
├── src/
│   ├── stepup/
│   │   ├── middleware.py      # StepUpMiddleware
│   │   ├── policy.py          # YAML → veredito (função pura)
│   │   ├── client.py          # httpx → auth-service
│   │   ├── tools.py           # auth_status / auth_unlock / auth_check
│   │   └── schema.py          # injeção/remoção de _stepup_*
│   └── authsvc/
│       ├── api.py             # FastAPI
│       ├── webauthn.py        # registro + asserção
│       ├── sessions.py
│       ├── challenges.py
│       ├── confirmations.py
│       ├── store.py           # SQLite WAL + migrações
│       └── audit.py
├── web/                       # 3 telas: register, unlock, confirm
├── policies/policy.example.yaml
├── tests/
│   ├── unit/
│   └── security/              # a suíte da §20
├── docker/
│   ├── Dockerfile.gateway
│   ├── Dockerfile.authsvc
│   └── docker-compose.yml
├── scripts/
│   ├── start-stack.ps1
│   └── install-scheduled-task.ps1
└── docs/superpowers/specs/
```

---

## 17. Modelo de dados

```sql
CREATE TABLE credentials (
  credential_id TEXT PRIMARY KEY,
  public_key    BLOB NOT NULL,
  sign_count    INTEGER NOT NULL DEFAULT 0,
  aaguid        TEXT,
  name          TEXT,
  created_at    INTEGER NOT NULL,
  last_used_at  INTEGER
);

CREATE TABLE challenges (
  challenge_id     TEXT PRIMARY KEY,
  kind             TEXT NOT NULL CHECK (kind IN ('unlock','confirm')),
  webauthn_challenge BLOB NOT NULL,
  tool_name        TEXT,
  args_digest      BLOB,
  mcp_session_id   TEXT,
  oauth_subject    TEXT,
  created_at       INTEGER NOT NULL,
  expires_at       INTEGER NOT NULL,
  used_at          INTEGER,
  result_taken_at  INTEGER,
  payload          BLOB  -- handle/token entregue uma unica vez via retirar_resultado()
);

CREATE TABLE sessions (
  handle_sha256       BLOB PRIMARY KEY,
  -- credential_id NAO tem FK de banco: sessions.criar() so e chamado depois
  -- de verificar_assercao() confirmar a credencial, entao a invariante ja e
  -- garantida na camada de aplicacao. Uma FK de banco quebraria os testes
  -- unitarios de sessions.py/confirmations.py, que testam a logica de sessao
  -- isolada da logica de credencial (nao inserem uma linha em `credentials`
  -- antes de criar a sessao de teste).
  credential_id       TEXT NOT NULL,
  oauth_subject       TEXT NOT NULL,
  mcp_session_id      TEXT,
  created_at          INTEGER NOT NULL,
  absolute_expires_at INTEGER NOT NULL,
  idle_expires_at     INTEGER NOT NULL,
  revoked_at          INTEGER
);

CREATE TABLE confirmations (
  token_sha256 BLOB PRIMARY KEY,
  args_digest  BLOB NOT NULL,
  tool_name    TEXT NOT NULL,
  expires_at   INTEGER NOT NULL,
  consumed_at  INTEGER
);

CREATE TABLE audit_log (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  ts         INTEGER NOT NULL,
  event      TEXT NOT NULL,
  tool_name  TEXT,
  level      INTEGER,
  outcome    TEXT NOT NULL,
  cred_id    TEXT,
  handle_prefix TEXT,          -- 8 chars, nunca o handle inteiro
  args_digest_hex TEXT,        -- digest, nunca os argumentos
  detail     TEXT
);
```

Não há tabela `devices` — device trust foi descartado (§11).

Exemplo de log (§17 do prompt de origem, satisfeito):

```
2026-08-16T15:31:04Z AUTH_SUCCESS   cred=passkey-celular   method=webauthn
2026-08-16T15:42:11Z TOOL_ALLOWED   tool=obsidian_search   level=1 handle=vh_9f3a…
2026-08-16T15:44:52Z CONFIRM_OK     tool=obsidian_write_note level=2 digest=7c1e…
```

---

## 18. Docker vs host

**No Docker:** `gateway`, `auth-service`, `backend` (enquire-mcp), volume do
SQLite, volume de logs. Portas publicadas **apenas em `127.0.0.1`** — mesmo
padrão do compose que você já tem.

**No host Windows:** o túnel (Tailscale Funnel / Cloudflare Tunnel) e a tarefa
agendada. Motivo: o túnel já roda no host hoje e mantém a URL pública estável.

**Sobre a questão original "Docker prejudica Windows Hello/TPM/DPAPI?"** — a
pergunta deixou de existir. Com o MCP remoto-only, não há nada no host Windows
que participe da autenticação. O auth broker no host, proposto na §22 do prompt
de origem, **não deve ser construído.**

**Ponto crítico de operação — o RP ID do WebAuthn.** As passkeys são amarradas
ao domínio. `WEBAUTHN_RP_ID` precisa ser fixo para sempre; mudar de
`x.ts.net` para `auth.seudominio.com` **invalida todas as passkeys registradas**
e exige novo registro pelo bootstrap. Esta é a decisão mais irreversível do
projeto e precisa ser tomada **antes da Fase 1**.

**Startup no Windows:** estende o padrão de
`enquire-mcp-gateway/scripts/install-scheduled-task.ps1` — tarefa agendada no
logon → `start-stack.ps1` → `docker compose up -d` + healthcheck + sobe o túnel.

---

## 19. Plano de implementação

Detalhado no plano de implementação (arquivo separado). Em resumo:

- **Fase 0 — Sondagem.** Descobrir empiricamente se o Claude.ai remoto envia
  `Mcp-Session-Id` estável e se aceita propriedades `_stepup_*` no schema. Duas
  perguntas, ambas bloqueantes para decisões da Fase 2.
- **Fase 1 — `auth-service` sem MCP.** Store, WebAuthn, challenges, sessões, UI.
- **Fase 2 — `StepUpMiddleware` L0/L1** + policy engine + tools injetadas.
- **Fase 3 — Confirmação transacional L2** com `args_digest`.
- **Fase 4 — Audit, rate limit, hardening HTTP.**
- **Fase 5 — Docker + startup Windows.**
- **Fase 6 — Suíte de segurança (§20) e integração real com o enquire-mcp.**

---

## 20. Testes de segurança

Cada item vira um teste automatizado que **falha se a defesa for removida**.

| Teste | Deve resultar em |
|---|---|
| Session replay — handle expirado | rejeitado, `AUTH_REQUIRED` |
| Challenge replay — mesmo challenge duas vezes | segunda tentativa rejeitada |
| Confirmation replay — token consumido duas vezes | segunda rejeitada |
| **Args swap** — confirma tool inócua, executa outra | digest não bate → rejeitado |
| Brute force de handle | rate limit + audit; nenhum vazamento por timing |
| CSRF na UI de auth | rejeitado por `Origin` e CSRF token |
| Origem cruzada no WebAuthn | asserção inválida (o protocolo já garante) |
| Sessão expirada por idle | rejeitada mesmo com absoluto vivo |
| Handle roubado tentando L2 | rejeitado — handle nunca eleva |
| **Outra conversa (Pessoa B)** | sem handle → `AUTH_REQUIRED` |
| **Prompt injection chamando `*_export`** | para em `CONFIRMATION_REQUIRED` |
| Cliente MCP diferente com handle válido | aceito em L1 (esperado), barrado em L2 |
| Tool nova não mapeada | tratada como L2 |
| `signCount` regredindo | rejeitado (clone de autenticador) |

---

## 21. Decisões em aberto

1. **`WEBAUTHN_RP_ID` definitivo.** Bloqueante para a Fase 1. Irreversível.
2. **`Mcp-Session-Id` do Claude.ai remoto.** Resposta na Fase 0; decide se o
   binding de transporte é reforço real ou apenas código morto.
3. **Propriedades `_stepup_*` no schema.** Se algum cliente rejeitar, o plano B é
   um campo aninhado dentro de um objeto já existente, ou header MCP.
4. **Bootstrap do primeiro registro.** Proposta: token de uso único impresso no
   log do container no primeiro start, válido por 10 min.
5. **Códigos de recuperação.** Se registrar 2+ passkeys for suficiente, não
   implementar. Decisão do dono.
6. **`--enable-write` do enquire-mcp.** Confirmado que permanece ligado; toda
   escrita passa a exigir confirmação L2.

---

## Anexo — princípios obrigatórios, verificados

| # | Princípio | Onde é satisfeito |
|---|---|---|
| 1 | Claude não é identidade | §5.1, §12 |
| 2 | Conta Claude pode ser compartilhada | §2/A1, §7 |
| 3 | Vault tem identidade própria | §5.2, WebAuthn |
| 4 | LLM não recebe a senha | não existe senha (§3) |
| 5 | LLM não recebe seed TOTP | não existe TOTP (§3) |
| 6 | LLM não recebe código TOTP | idem |
| 7 | Sem credenciais no `.mcp.json` | §12.3 — só handle efêmero |
| 8 | Sem credenciais no `claude_desktop_config.json` | idem |
| 9 | Nenhum segredo em log | §17 — prefixos e digests |
| 10 | Sessões expiram | §9.2 |
| 11 | Step-up para operações críticas | §10, §8.2 |
| 12 | Política pertence ao MCP/Vault | §13 |
| 13 | Prompt injection é ameaça real | §2/A4, §14 |
| 14 | Padrões criptográficos existentes | WebAuthn, HMAC-SHA256, SHA-256 |
| 15 | Sem protocolo próprio | §5, §8 |
