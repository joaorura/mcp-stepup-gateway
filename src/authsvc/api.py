"""FastAPI do auth-service. Rotas internas (gateway) e publicas (browser).

As internas exigem X-Gateway-Key e nunca sao expostas pelo tunel; as
publicas nunca recebem essa chave. Essa separacao e o que impede o mundo
externo de criar challenges arbitrarios.
"""
import hmac
import secrets
import threading
import time

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from src.authsvc import (
    audit,
    challenges,
    confirmations,
    digest,
    sessions,
    store,
    web,
    webauthn_svc as wsvc,
)
from src.authsvc.config import AppConfig


class NovoChallenge(BaseModel):
    kind: str
    tool: str | None = None
    args: dict | None = None
    mcp_session_id: str | None = None
    oauth_subject: str | None = None


class VerificarSessao(BaseModel):
    handle: str
    tool: str
    oauth_subject: str
    mcp_session_id: str | None = None


class ConsumirConfirmacao(BaseModel):
    token: str
    tool: str
    args: dict


class VerificarUnlock(BaseModel):
    challenge_id: str
    assertion: dict
    csrf: str = ""


class VerificarConfirm(BaseModel):
    challenge_id: str
    assertion: dict
    csrf: str = ""


class VerificarRegistro(BaseModel):
    token: str
    csrf: str = ""
    credential: dict
    nome: str = "passkey"


class VerificarRevogacao(BaseModel):
    challenge_id: str
    assertion: dict
    csrf: str = ""


def criar_app(cfg: AppConfig) -> FastAPI:
    app = FastAPI(title="vault auth-service", docs_url=None, redoc_url=None)
    conn = store.abrir(cfg.db)
    # Uma unica sqlite3.Connection e compartilhada por todo handler (todos
    # rodam em threads de worker do FastAPI). check_same_thread=False so
    # destrava o acesso entre threads -- NAO torna concorrente-seguro por si
    # so, porque o cache de prepared statements do modulo sqlite3 do Python
    # nao e sincronizado. Por isso todo trecho que toca `conn` roda dentro
    # deste lock; ver docstring de store.abrir para o detalhe.
    lock = threading.Lock()
    if cfg.purge_on_start:
        sessions.purgar(conn)
        challenges.purgar_expiradas(conn, int(time.time()))

    def exige_gateway(x_gateway_key: str = Header(default="")) -> None:
        # compare_digest, nunca == -- senao o tempo de resposta vaza quantos
        # bytes do prefixo bateram, e a chave compartilhada vira forca-bruta.
        if not hmac.compare_digest(x_gateway_key, cfg.gateway_key):
            raise HTTPException(status_code=401, detail="nao autorizado")

    @app.get("/healthz")
    def healthz() -> dict:
        return {"ok": True}

    @app.post("/internal/challenges", dependencies=[Depends(exige_gateway)])
    def criar_challenge(body: NovoChallenge) -> dict:
        if body.kind not in challenges.TTL:
            raise HTTPException(status_code=400, detail="kind invalido")
        args_digest = None
        args_json = None
        if body.kind == "confirm":
            if not body.tool:
                raise HTTPException(status_code=400, detail="tool obrigatoria")
            args_digest = digest.calcular(cfg.digest_key, body.tool,
                                          body.args or {})
            # Mesmo JSON canonico que vira o digest -- o que a tela de
            # /confirm mostra ao humano e garantidamente o que foi assinado,
            # nao uma serializacao paralela que poderia divergir.
            args_json = digest.canonicalizar(body.args or {}).decode("utf-8")
        agora = int(time.time())
        with lock:
            cid, _ = challenges.criar(
                conn, body.kind, agora, tool=body.tool, args_digest=args_digest,
                args_json=args_json, mcp_session_id=body.mcp_session_id,
                oauth_subject=body.oauth_subject)
            # audit registrado so apos o INSERT ter sucesso -- um challenge que
            # falhou a criar (kind/tool invalidos) ja levantou HTTPException
            # acima e nunca chega aqui, entao nao ha linha de auditoria para ele.
            audit.registrar(conn, agora, "CHALLENGE_CREATED", "ok", tool=body.tool)
        rota = "unlock" if body.kind == "unlock" else "confirm"
        return {"challenge_id": cid,
                "url": f"{cfg.origin}/{rota}?c={cid}",
                "expires_in": challenges.TTL[body.kind]}

    @app.get("/internal/challenges/{cid}/result",
             dependencies=[Depends(exige_gateway)])
    def resultado(cid: str) -> dict:
        with lock:
            payload = challenges.retirar_resultado(conn, cid, int(time.time()))
        if payload is None:
            return {"status": "pending"}
        return {"status": "confirmed", "value": payload.decode("utf-8")}

    @app.post("/internal/sessions/verify", dependencies=[Depends(exige_gateway)])
    def verificar_sessao(body: VerificarSessao) -> dict:
        agora = int(time.time())
        with lock:
            v = sessions.verificar(conn, body.handle, body.oauth_subject, agora,
                                   mcp_session_id=body.mcp_session_id)
            # todo veredito -- permitido ou negado -- vira linha de auditoria;
            # e a trilha que distingue "ninguem tentou" de "tentou e foi negado".
            audit.registrar(
                conn, agora, "TOOL_ALLOWED" if v.valido else "TOOL_DENIED",
                "ok" if v.valido else v.motivo, tool=body.tool,
                nivel=1 if v.valido else None, cred_id=v.credential_id,
                handle=body.handle)
        return {"valid": v.valido, "reason": v.motivo,
                "level": 1 if v.valido else 0, "expires_in": v.expira_em}

    @app.post("/internal/confirmations/consume",
              dependencies=[Depends(exige_gateway)])
    def consumir_confirmacao(body: ConsumirConfirmacao) -> dict:
        agora = int(time.time())
        d = digest.calcular(cfg.digest_key, body.tool, body.args)
        with lock:
            ok = confirmations.consumir(conn, body.token, body.tool, d, agora)
            audit.registrar(
                conn, agora, "CONFIRM_OK" if ok else "CONFIRM_DENIED",
                "ok" if ok else "invalido", tool=body.tool, args_digest=d)
        return {"ok": ok}

    # ---------------- rotas publicas (browser, pelo tunel) ----------------
    #
    # Nunca aceitam X-Gateway-Key -- nenhuma delas depende de exige_gateway, e
    # nenhuma le esse header. Isso e o que impede a chave interna de virar
    # bypass do lado exposto ao tunel.

    wcfg = wsvc.Config(rp_id=cfg.rp_id, rp_name=cfg.rp_name, origin=cfg.origin)
    app.mount("/static", StaticFiles(directory=str(web.WEB)), name="static")

    csrf_por_challenge: dict[str, str] = {}
    registro_challenge: dict[str, bytes] = {}
    bootstrap = secrets.token_urlsafe(16)
    print(f"[bootstrap] token de registro (10 min): {bootstrap}", flush=True)
    bootstrap_expira = int(time.time()) + 600

    @app.middleware("http")
    async def _headers_seguranca(request: Request, call_next):
        # setdefault, nao atribuicao direta: aplica a TODA resposta -- 200,
        # 403, 404 -- inclusive as que HTTPException gera, sem precisar que
        # cada rota lembre de passar headers=web.HEADERS na mao.
        resposta = await call_next(request)
        for chave, valor in web.HEADERS.items():
            resposta.headers.setdefault(chave, valor)
        return resposta

    def _checa_origem(request: Request) -> None:
        origem = request.headers.get("origin")
        if origem is not None and origem != cfg.origin:
            raise HTTPException(status_code=403, detail="origem invalida")

    def _checa_sec_fetch_site(request: Request) -> None:
        # Fetch Metadata: navegadores modernos mandam este header em TODA
        # requisicao de fetch()/XHR, mesmo same-origin -- diferente do
        # Origin (que so vem em alguns casos), este e dificil de forjar sem
        # ser, de fato, o proprio navegador nesta mesma pagina. Exigir a
        # presenca (nao so validar quando presente) fecha o caminho de um
        # atacante disparando POST cru sem passar por um navegador real.
        if request.headers.get("sec-fetch-site") != "same-origin":
            raise HTTPException(status_code=403, detail="sec-fetch-site invalido")

    def _checa_csrf(cid: str, enviado: str) -> None:
        # Checado ANTES de qualquer verificacao WebAuthn -- rejeita rapido,
        # sem gastar a criptografia cara, quando o token nao bate.
        esperado = csrf_por_challenge.get(cid, "")
        if not esperado or not hmac.compare_digest(esperado, enviado or ""):
            raise HTTPException(status_code=403, detail="csrf invalido")

    def _valida_bootstrap(t: str) -> None:
        if (int(time.time()) > bootstrap_expira
                or not hmac.compare_digest(t or "", bootstrap)):
            raise HTTPException(status_code=403, detail="bootstrap invalido")

    def _linha_pendente(cid: str, agora: int):
        """SELECT sem lock proprio -- so chamar de dentro de um `with lock:`
        ja adquirido (rotas de verify) ou via _pendente(), que adquire por
        voce. Nunca chame isto fora de um lock: e exatamente o acesso
        concorrente sem exclusao mutua que corrompeu a conexao na Task 10.

        NAO filtra por `kind` -- quem chama e responsavel por comparar
        `linha["kind"]` com o que espera antes de usar qualquer outro campo
        da linha. Ver Finding C1 do review da Task 13: sem essa checagem,
        um challenge de unlock e um de confirm sao intercambiaveis (a tela
        errada renderiza vazia, ou pior, aprova o nivel errado)."""
        return conn.execute(
            "SELECT * FROM challenges WHERE challenge_id=? AND used_at IS NULL"
            " AND expires_at >= ?", (cid, agora)).fetchone()

    def _pendente(cid: str, kind: str):
        with lock:
            linha = _linha_pendente(cid, int(time.time()))
        if linha is None or linha["kind"] != kind:
            raise HTTPException(status_code=404, detail="challenge invalido")
        return linha

    def _cred_ids() -> list[str]:
        with lock:
            linhas = conn.execute(
                "SELECT credential_id FROM credentials").fetchall()
        return [r["credential_id"] for r in linhas]

    def _opcoes_para(cid: str, kind: str) -> dict:
        with lock:
            linha = _linha_pendente(cid, int(time.time()))
            if linha is None or linha["kind"] != kind:
                raise HTTPException(status_code=404, detail="challenge invalido")
            cred_ids = [r["credential_id"] for r in conn.execute(
                "SELECT credential_id FROM credentials").fetchall()]
        if not cred_ids:
            raise HTTPException(status_code=409, detail="nenhuma passkey registrada")
        return wsvc.opcoes_asserção(wcfg, bytes(linha["webauthn_challenge"]),
                                    cred_ids)

    # --- unlock: aprova leitura por 15 minutos ---

    @app.get("/unlock")
    def tela_unlock(c: str = ""):
        _pendente(c, "unlock")
        csrf = secrets.token_urlsafe(24)
        csrf_por_challenge[c] = csrf
        return web.render("unlock.html", challenge_id=c, csrf=csrf)

    @app.get("/unlock/options")
    def opcoes_unlock(c: str = ""):
        return _opcoes_para(c, "unlock")

    @app.post("/unlock/verify")
    def verificar_unlock(body: VerificarUnlock, request: Request) -> dict:
        _checa_origem(request)
        _checa_sec_fetch_site(request)
        _checa_csrf(body.challenge_id, body.csrf)
        agora = int(time.time())
        with lock:
            linha = _linha_pendente(body.challenge_id, agora)
            if linha is None or linha["kind"] != "unlock":
                raise HTTPException(status_code=404, detail="challenge invalido")
            try:
                cred_id = wsvc.verificar_asserção(
                    conn, wcfg, bytes(linha["webauthn_challenge"]),
                    body.assertion, agora)
            except wsvc.ErroWebAuthn:
                audit.registrar(conn, agora, "UNLOCK_DENIED", "webauthn_invalido")
                raise HTTPException(status_code=403, detail="verificacao invalida")
            if challenges.consumir(conn, body.challenge_id, agora) is None:
                raise HTTPException(status_code=409, detail="challenge ja usado")
            handle = sessions.criar(conn, cred_id, linha["oauth_subject"] or "",
                                    agora, mcp_session_id=linha["mcp_session_id"])
            # payload e o UNICO jeito do handle sair daqui -- o gateway o
            # retira via /internal/challenges/{id}/result. O corpo desta
            # resposta HTTP nunca devolve o handle em claro, e nao ha cookie:
            # posse do handle nao pode virar prova de identidade do dono (o
            # mesmo handle e deliberadamente visivel para a LLM -- ver
            # Finding C2 do review da Task 13).
            challenges.guardar_resultado(conn, body.challenge_id,
                                         handle.encode("utf-8"), agora)
            audit.registrar(conn, agora, "UNLOCK_OK", "ok", cred_id=cred_id,
                            handle=handle)
        csrf_por_challenge.pop(body.challenge_id, None)
        return {"ok": True}

    # --- confirm: aprova UMA execucao de UMA tool com args exatos ---

    @app.get("/confirm")
    def tela_confirm(c: str = ""):
        linha = _pendente(c, "confirm")
        csrf = secrets.token_urlsafe(24)
        csrf_por_challenge[c] = csrf
        # Argumentos vem do auth-service (coluna args_json, gravada no
        # /internal/challenges), nao da LLM, e sao escapados por web.render.
        # E este texto que o humano usa para decidir (§14 da spec).
        return web.render("confirm.html", challenge_id=c, csrf=csrf,
                          tool=linha["tool_name"] or "",
                          args=linha["args_json"] or "{}")

    @app.get("/confirm/options")
    def opcoes_confirm(c: str = ""):
        return _opcoes_para(c, "confirm")

    @app.post("/confirm/verify")
    def verificar_confirm(body: VerificarConfirm, request: Request) -> dict:
        _checa_origem(request)
        _checa_sec_fetch_site(request)
        _checa_csrf(body.challenge_id, body.csrf)
        agora = int(time.time())
        with lock:
            linha = _linha_pendente(body.challenge_id, agora)
            if linha is None or linha["kind"] != "confirm":
                raise HTTPException(status_code=404, detail="challenge invalido")
            try:
                cred_id = wsvc.verificar_asserção(
                    conn, wcfg, bytes(linha["webauthn_challenge"]),
                    body.assertion, agora)
            except wsvc.ErroWebAuthn:
                audit.registrar(conn, agora, "CONFIRM_APPROVAL_DENIED",
                                "webauthn_invalido", tool=linha["tool_name"])
                raise HTTPException(status_code=403, detail="verificacao invalida")
            if challenges.consumir(conn, body.challenge_id, agora) is None:
                raise HTTPException(status_code=409, detail="challenge ja usado")
            # args_digest ja foi calculado e gravado no /internal/challenges
            # que criou este challenge -- reusa-lo aqui e o que amarra o
            # token emitido aos args EXATOS que o humano viu na tela.
            token = confirmations.emitir(conn, linha["tool_name"],
                                         bytes(linha["args_digest"]), agora)
            challenges.guardar_resultado(conn, body.challenge_id,
                                         token.encode("utf-8"), agora)
            audit.registrar(conn, agora, "CONFIRM_APPROVED", "ok",
                            tool=linha["tool_name"], cred_id=cred_id,
                            args_digest=bytes(linha["args_digest"]))
        csrf_por_challenge.pop(body.challenge_id, None)
        return {"ok": True}

    # --- register: so com o token de bootstrap impresso no console ---

    @app.get("/register")
    def tela_register(t: str = ""):
        _valida_bootstrap(t)
        csrf = secrets.token_urlsafe(24)
        csrf_por_challenge[t] = csrf
        return web.render("register.html", token=t, csrf=csrf)

    @app.get("/register/options")
    def opcoes_register(t: str = ""):
        _valida_bootstrap(t)
        challenge = secrets.token_bytes(32)
        registro_challenge[t] = challenge
        return wsvc.opcoes_registro(wcfg, challenge, _cred_ids())

    @app.post("/register/verify")
    def verificar_registro_web(body: VerificarRegistro, request: Request) -> dict:
        _checa_origem(request)
        _checa_sec_fetch_site(request)
        _valida_bootstrap(body.token)
        _checa_csrf(body.token, body.csrf)
        challenge = registro_challenge.get(body.token)
        if challenge is None:
            raise HTTPException(status_code=404, detail="nenhum registro pendente")
        agora = int(time.time())
        with lock:
            try:
                cred_id = wsvc.verificar_registro(conn, wcfg, challenge,
                                                  body.credential, body.nome, agora)
            except wsvc.ErroWebAuthn:
                audit.registrar(conn, agora, "REGISTER_DENIED", "webauthn_invalido")
                raise HTTPException(status_code=403, detail="registro invalido")
            audit.registrar(conn, agora, "REGISTER_OK", "ok", cred_id=cred_id)
        registro_challenge.pop(body.token, None)
        csrf_por_challenge.pop(body.token, None)
        return {"ok": True, "credential_id": cred_id}

    # --- revoke-all: derruba TODAS as sessoes ativas -----------------------
    #
    # So com toque de passkey FRESCO -- nunca por posse de um handle/cookie.
    # Um handle vazado (pro LLM, ou pra quem reabrir a mesma conversa
    # compartilhada -- cenario A8 da spec) so compra L1 de leitura; se
    # bastasse apresentar o handle para derrubar todas as sessoes do dono,
    # o vazamento viraria uma negacao de servico trivial (Finding C2).
    #
    # Reusa kind="unlock" de proposito -- mesma cerimonia de asserção do
    # unlock normal, sem precisar de um novo valor no CHECK de `challenges`.
    # A propria rota cria o challenge (como /register cria o seu), porque
    # quem inicia este fluxo e o navegador do dono diretamente, nao o
    # gateway: nao ha "tool call" nem args para mostrar, so uma pagina que o
    # dono acessa por conta propria quando suspeita de vazamento.

    @app.get("/sessions/revoke-all")
    def tela_revoke_all():
        agora = int(time.time())
        with lock:
            cid, _ = challenges.criar(conn, "unlock", agora)
        csrf = secrets.token_urlsafe(24)
        csrf_por_challenge[cid] = csrf
        return web.render("revoke_all.html", challenge_id=cid, csrf=csrf)

    @app.get("/sessions/revoke-all/options")
    def opcoes_revoke_all(c: str = ""):
        return _opcoes_para(c, "unlock")

    @app.post("/sessions/revoke-all/verify")
    def verificar_revoke_all(body: VerificarRevogacao, request: Request) -> dict:
        _checa_origem(request)
        _checa_sec_fetch_site(request)
        _checa_csrf(body.challenge_id, body.csrf)
        agora = int(time.time())
        with lock:
            linha = _linha_pendente(body.challenge_id, agora)
            if linha is None or linha["kind"] != "unlock":
                raise HTTPException(status_code=404, detail="challenge invalido")
            try:
                cred_id = wsvc.verificar_asserção(
                    conn, wcfg, bytes(linha["webauthn_challenge"]),
                    body.assertion, agora)
            except wsvc.ErroWebAuthn:
                audit.registrar(conn, agora, "REVOKE_ALL_DENIED",
                                "webauthn_invalido")
                raise HTTPException(status_code=403, detail="verificacao invalida")
            if challenges.consumir(conn, body.challenge_id, agora) is None:
                raise HTTPException(status_code=409, detail="challenge ja usado")
            n = sessions.revogar_todas(conn, agora)
            audit.registrar(conn, agora, "SESSIONS_REVOKED", "ok", cred_id=cred_id)
        csrf_por_challenge.pop(body.challenge_id, None)
        return {"ok": True, "revoked": n}

    app.state.conn = conn
    app.state.cfg = cfg
    app.state.bootstrap = bootstrap  # so para os testes lerem sem parsear stdout
    return app
