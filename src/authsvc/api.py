"""FastAPI do auth-service. Rotas internas (gateway) e publicas (browser).

As internas exigem X-Gateway-Key e nunca sao expostas pelo tunel; as
publicas nunca recebem essa chave. Essa separacao e o que impede o mundo
externo de criar challenges arbitrarios.
"""
import hmac
import threading
import time

from fastapi import Depends, FastAPI, Header, HTTPException
from pydantic import BaseModel

from src.authsvc import audit, challenges, confirmations, digest, sessions, store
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
        if body.kind == "confirm":
            if not body.tool:
                raise HTTPException(status_code=400, detail="tool obrigatoria")
            args_digest = digest.calcular(cfg.digest_key, body.tool,
                                          body.args or {})
        agora = int(time.time())
        with lock:
            cid, _ = challenges.criar(
                conn, body.kind, agora, tool=body.tool, args_digest=args_digest,
                mcp_session_id=body.mcp_session_id,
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

    app.state.conn = conn
    app.state.cfg = cfg
    return app
