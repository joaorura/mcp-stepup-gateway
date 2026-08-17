# Roteiro de verificacao manual -- ponta a ponta

Nao automatizado, de proposito: os passos 3, 4, 6 e 7 exigem um cliente MCP
remoto de verdade (Claude.ai, via Custom Connector) e uma ceremonia real de
passkey num dispositivo fisico -- nao ha como simular isso num teste
automatizado sem reimplementar o proprio WebAuthn do lado do "atacante", o
que provaria menos do que rodar contra o navegador real.

Este arquivo e o roteiro; **rode-o manualmente** antes de considerar a Task
20 (e, por extensao, a fase de integracao real) concluida. Qualquer
divergencia do "esperado" vira issue antes disso -- especialmente o Passo 7,
que e o teste do requisito central do projeto ("Pessoa B nao pode, de jeito
nenhum", exceto pelo caso A8 documentado no README).

Pre-requisitos: `.env` preenchido (ver `.env.example`), Docker instalado,
uma conta Google na `ALLOWED_EMAILS`, um celular com passkey/biometria e,
de preferencia, um gerenciador de senhas com suporte a passkey (1Password,
Bitwarden, iCloud Keychain, etc.) para o Passo 2.

---

## Passo 1 -- Subir o stack e capturar o bootstrap token

```bash
cd mcp-stepup-gateway
docker compose --env-file .env -f docker/docker-compose.yml up -d --build
docker compose --env-file .env -f docker/docker-compose.yml logs -f auth-service
```

**Esperado:** uma linha nos logs do `auth-service` no formato:

```
[bootstrap] token de registro (10 min): <token>
```

O token e valido por 10 minutos (`bootstrap_expira`, `src/authsvc/api.py`).
Se voce demorar mais que isso para chegar ao Passo 2, reinicie o
`auth-service` (`docker compose restart auth-service`) para gerar um token
novo -- **isso tambem apaga sessoes/challenges pendentes**, porque
`SESSION_PURGE_ON_START=true` por padrao.

Confirme tambem que os tres servicos estao de pe:

```bash
docker compose --env-file .env -f docker/docker-compose.yml ps
```

`gateway` e `auth-service` devem estar `Up`; `auth-service` deve estar
`healthy` (tem healthcheck). `backend` deve estar `Up` sem publicar porta
no host (`3000/tcp`, sem `0.0.0.0:...->` na coluna de portas) -- se
publicar, algo foi alterado no compose e a superficie de ataque cresceu.

---

## Passo 2 -- Registrar as passkeys

Abra `<PUBLIC_BASE_URL>/register?t=<token>` (o token do Passo 1) no
navegador do **celular**. Complete o registro com a biometria/PIN do
aparelho.

Em seguida, na **mesma URL** (o token de bootstrap ainda vale pelos 10
minutos, e pode registrar mais de uma credencial), registre uma **segunda**
passkey num gerenciador de senhas (1Password, Bitwarden, etc.) rodando no
computador que voce vai usar no dia a dia.

**Esperado:**
- As duas telas de registro completam sem erro e confirmam a passkey criada.
- Ter duas passkeys registradas e a mitigacao deliberada deste projeto para
  "perdi o celular" -- nao ha codigo de recuperacao (decisao aberta 5 da
  spec, resolvida assim de proposito: um sistema de recuperacao seria um
  segundo fator mais fraco convivendo com o forte).
- Depois de expirado, `/register?t=<token antigo>` deve devolver `403`
  ("bootstrap invalido") -- vale testar isso tambem, para confirmar que o
  token nao fica valido para sempre.

---

## Passo 3 -- Conectar o Custom Connector no Claude.ai e chamar uma leitura

Em claude.ai -> Settings -> Connectors -> Add custom connector, cole
`<PUBLIC_BASE_URL>/mcp`. Deixe os campos de OAuth Client vazios (o gateway
suporta registro dinamico). Complete o login Google com uma conta presente
em `ALLOWED_EMAILS`.

Numa conversa nova, peca ao Claude para buscar algo no vault (ex.: "busque
notas sobre X" -- aciona `obsidian_search` ou equivalente, nivel 1 na
`policies/policy.yaml`; note que so as tres tools de auth injetadas levam o
prefixo `vault_` -- as tools do backend, como `obsidian_search`, mantem o
nome original, ver `src/stepup/tools.py`).

**Esperado:** a tool retorna
`{"status": "AUTH_REQUIRED", "reason": "no_session", "challenge_id": ...,
"auth_url": ..., "next_step": "auth_check", "instructions": ...}`.
O Claude deve mostrar a `auth_url` a voce **sem** pedir senha, codigo ou
qualquer credencial no chat -- se ele pedir, o texto de `instructions`
(`src/stepup/tools.py`) falhou em orientar o agente, e isso e um bug.

---

## Passo 4 -- Aprovar e confirmar via `vault_auth_check`

Abra a `auth_url` do Passo 3 (em qualquer dispositivo com uma das duas
passkeys registradas) e aprove com a passkey.

De volta na conversa do Claude, peca para checar a autenticacao (aciona
`vault_auth_check` com o `challenge_id`).

**Esperado:** `{"authenticated": true, "status": "confirmed",
"auth_handle": "vh_..."}`. O handle e devolvido **uma unica vez** aqui --
a tela de aprovacao no navegador nunca mostra o handle (so "Vault destravado
por 15 min"). Confirme tambem que a tela de aprovacao mostrou esse texto,
nao o handle em si.

---

## Passo 5 -- Repetir a leitura com o handle

Peca a mesma busca do Passo 3 de novo, na mesma conversa.

**Esperado:** desta vez o Claude usa o `auth_handle` obtido e a tool
devolve o resultado real do vault (nao mais `AUTH_REQUIRED`). Isso prova
que uma sessao de nivel 1 valida realmente autoriza chamadas subsequentes
sem repetir a passkey a cada tool call.

---

## Passo 6 -- Chamar uma tool de escrita (nivel 2)

Peca ao Claude para criar ou anexar conteudo a uma nota (aciona
`obsidian_create_note`, `obsidian_append_to_note` ou equivalente -- nivel 2
em `policies/policy.yaml`).

**Esperado:** `{"status": "CONFIRMATION_REQUIRED", "tool": ...,
"args_preview": ..., "challenge_id": ..., "auth_url": ..., "expires_in":
...}`. Abra a `auth_url`: a tela deve mostrar o **caminho exato** da nota e
o conteudo que sera escrito -- renderizado pelo `auth-service` a partir do
que ele proprio recebeu (`args_digest`), nunca texto vindo da LLM. Aprove
com a passkey (toque por chamada -- nivel 2 nunca reaproveita uma sessao de
nivel 1). Confirme que a escrita realmente aconteceu no vault depois da
aprovacao.

---

## Passo 7 -- **O teste do requisito central: segunda conversa**

Abra uma **segunda conversa nova** no Claude (mesma conta Google, mesmo
Custom Connector) e peca a mesma leitura do Passo 3/5.

**Esperado:** `AUTH_REQUIRED` de novo -- a segunda conversa **nao** herda o
handle da primeira, mesmo a sessao de nivel 1 ainda estando dentro da
janela de 15 minutos. Isto e o requisito central do projeto ("Pessoa B nao
pode, de jeito nenhum, usar uma conversa diferente para herdar acesso").

Se este passo falhar (a segunda conversa herdar o handle), **pare** -- isso
e uma falha do requisito central, nao uma divergencia cosmetica, e bloqueia
a conclusao da fase.

Note a diferenca para o caso A8 da spec (documentado no README, secao
"Limitacoes conhecidas"): A8 e sobre a **mesma** conversa sendo reaberta por
outra pessoa (ex.: historico compartilhado da conta Claude), nao sobre uma
conversa nova. Este Passo 7 testa conversa nova; não é o mesmo teste que
A8, e ambos precisam ser entendidos como cenarios distintos.

---

## Passo 8 -- Expiracao da sessao (16 minutos)

Espere 16 minutos (mais que o TTL absoluto de 15 min, `TTL_ABSOLUTO = 900`
em `src/authsvc/sessions.py`) sem usar o handle, e repita a leitura do
Passo 3/5 na conversa original.

**Esperado:** `AUTH_REQUIRED` de novo -- o handle expirou e precisa de novo
unlock. (Repare que o idle timeout e mais curto, 5 min -- `TTL_IDLE = 300`
-- entao esperar 16 minutos tambem cobre esse caso; se quiser testar o
idle timeout isoladamente, use 6 minutos sem nenhuma chamada.)

---

## Passo 9 -- Conferir o `audit_log`

Inspecione o audit log do `auth-service` (SQLite, tabela `audit_log` --
ver `docker exec` no volume `authdata`, ou uma query direta se voce montou
o volume em algum lugar acessivel).

**Esperado, para TODAS as linhas geradas pelos passos acima:**
- Nenhum handle **completo** aparece -- no maximo `handle_prefix` (8
  caracteres, ver spec secao sobre o audit log). O handle em claro nunca e
  persistido em lugar nenhum (nem a tabela `sessions` guarda mais que
  `handle_sha256`).
- Nenhum **conteudo de nota** aparece -- nem o texto lido no Passo 5, nem
  o texto escrito no Passo 6. O `args_digest` (HMAC-SHA256) e o que fica
  registrado para a confirmacao de nivel 2, nao os argumentos em claro.
- Os eventos esperados estao todos presentes: pelo menos um
  `TOOL_ALLOWED` (leitura, nivel 1), um `CONFIRM_OK` (escrita, nivel 2), e
  os challenges do Passo 3/4 e 6 com seus `challenge_id`.

Se qualquer uma dessas tres condicoes falhar, e um vazamento de dado
sensivel pelo log de auditoria -- trate como bug bloqueante, nao como nota
de rodape (RS-6 da spec: "Nenhum segredo, conteudo de nota, query em claro,
ou handle completo" pode aparecer em log).

---

## Registrando o resultado

Depois de rodar os 9 passos, registre o resultado (data, quem rodou, quais
passos passaram, qualquer divergencia e a issue aberta para ela) no lugar
combinado com o time -- este arquivo e o roteiro, nao o log de execucao.
