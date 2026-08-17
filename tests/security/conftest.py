"""Aparato da suite de ataque: tudo real, nada dublado.

Regra desta suite: o alvo de cada teste nunca pode ser substituido por um
duble. Por isso aqui tem SQLite de verdade, HMAC de verdade e um
autenticador de software que produz assinaturas ES256 que a propria
py_webauthn verifica. Sem isso, "origem cruzada", "sem user verification" e
"sign_count regrediu" viravam testes de mock, e passariam mesmo se a
verificacao criptografica fosse removida do caminho.
"""
import hashlib
import json
import re

import cbor2
import httpx
import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi.testclient import TestClient
from webauthn.helpers import base64url_to_bytes, bytes_to_base64url

from src.authsvc.api import AppConfig, criar_app
from src.stepup import client as cliente_mod
from src.stepup.client import AuthClient
from src.stepup.middleware import StepUpMiddleware
from src.stepup.policy import Policy

K = "gateway-key"
DIGEST_KEY = b"d" * 32
RP_ID = "auth.exemplo.net"
ORIGEM = "https://auth.exemplo.net"
ORIGEM_HOSTIL = "https://mal.example"
RP_ID_HOSTIL = "mal.example"

# Sec-Fetch-Site: um navegador de verdade manda isto sozinho em toda chamada
# fetch() same-origin. Nos testes que precisam CHEGAR na logica da rota ele
# tem de ser simulado; os testes de CSRF sao justamente os que o omitem.
SFS = {"Sec-Fetch-Site": "same-origin"}

SUBJECT = "sub-A"


def csrf_de(corpo: str) -> str:
    m = re.search(r'data-csrf="([^"]+)"', corpo)
    assert m, "csrf nao encontrado no HTML"
    return m.group(1)


def challenge_de(corpo: str) -> str:
    m = re.search(r'data-challenge="([^"]+)"', corpo)
    assert m, "challenge nao encontrado no HTML"
    return m.group(1)


# ---------------------------------------------------------------------------
# Autenticador de software
# ---------------------------------------------------------------------------

class Autenticador:
    """Passkey de software com chave ES256 real.

    Cada parametro de `assinar` corresponde a um ataque: `origem` forja o
    clientDataJSON de um site de phishing, `uv=False` simula um
    autenticador que so provou presenca, `rp_id` troca o rpIdHash, e
    `sign_count` explicito permite regredir o contador (clone).
    """

    def __init__(self, raw_id: bytes = b"\x01" * 16):
        self._chave = ec.generate_private_key(ec.SECP256R1())
        self.raw_id = raw_id
        self.id = bytes_to_base64url(raw_id)
        self.sign_count = 0

    def _cose(self) -> bytes:
        n = self._chave.public_key().public_numbers()
        return cbor2.dumps({1: 2, 3: -7, -1: 1,
                            -2: n.x.to_bytes(32, "big"),
                            -3: n.y.to_bytes(32, "big")})

    def _client_data(self, tipo: str, desafio: bytes, origem: str) -> bytes:
        return json.dumps({"type": tipo,
                           "challenge": bytes_to_base64url(desafio),
                           "origin": origem,
                           "crossOrigin": False},
                          separators=(",", ":")).encode("utf-8")

    def _auth_data(self, *, uv: bool, up: bool, rp_id: str, sign_count: int,
                   atestado: bool) -> bytes:
        flags = (0x01 if up else 0) | (0x04 if uv else 0) | (0x40 if atestado else 0)
        dados = (hashlib.sha256(rp_id.encode("utf-8")).digest()
                 + bytes([flags]) + sign_count.to_bytes(4, "big"))
        if atestado:
            dados += (b"\x00" * 16 + len(self.raw_id).to_bytes(2, "big")
                      + self.raw_id + self._cose())
        return dados

    def registrar(self, desafio: bytes, *, uv: bool = True,
                  origem: str = ORIGEM, rp_id: str = RP_ID) -> dict:
        auth_data = self._auth_data(uv=uv, up=True, rp_id=rp_id, sign_count=0,
                                    atestado=True)
        att = cbor2.dumps({"fmt": "none", "attStmt": {}, "authData": auth_data})
        return {"id": self.id, "rawId": self.id, "type": "public-key",
                "response": {
                    "clientDataJSON": bytes_to_base64url(
                        self._client_data("webauthn.create", desafio, origem)),
                    "attestationObject": bytes_to_base64url(att)}}

    def assinar(self, desafio: bytes, *, uv: bool = True, up: bool = True,
                origem: str = ORIGEM, rp_id: str = RP_ID,
                sign_count: int | None = None) -> dict:
        if sign_count is None:
            self.sign_count += 1
            sign_count = self.sign_count
        auth_data = self._auth_data(uv=uv, up=up, rp_id=rp_id,
                                    sign_count=sign_count, atestado=False)
        client_data = self._client_data("webauthn.get", desafio, origem)
        assinatura = self._chave.sign(
            auth_data + hashlib.sha256(client_data).digest(),
            ec.ECDSA(hashes.SHA256()))
        return {"id": self.id, "rawId": self.id, "type": "public-key",
                "response": {
                    "clientDataJSON": bytes_to_base64url(client_data),
                    "authenticatorData": bytes_to_base64url(auth_data),
                    "signature": bytes_to_base64url(assinatura)}}


# ---------------------------------------------------------------------------
# App real
# ---------------------------------------------------------------------------

@pytest.fixture
def cfg(tmp_path):
    return AppConfig(db=str(tmp_path / "s.db"), rp_id=RP_ID, rp_name="Vault",
                     origin=ORIGEM, gateway_key=K, digest_key=DIGEST_KEY,
                     purge_on_start=True)


@pytest.fixture
def cli(cfg):
    return TestClient(criar_app(cfg))


@pytest.fixture
def gk():
    return {"X-Gateway-Key": K}


@pytest.fixture
def conn(cli):
    return cli.app.state.conn


# ---------------------------------------------------------------------------
# Cerimonias legitimas -- o ponto de partida de cada ataque
# ---------------------------------------------------------------------------

class Fluxo:
    """Executa as cerimonias legitimas ponta a ponta pelas rotas reais.

    Os ataques partem de um estado que NASCEU valido (handle de um unlock de
    verdade, token de uma aprovacao de verdade). Fabricar esse estado na mao,
    escrevendo direto no banco, testaria um sistema diferente do que roda.
    """

    def __init__(self, cli: TestClient, aut: Autenticador):
        self.cli = cli
        self.aut = aut
        self.gk = {"X-Gateway-Key": K}

    # --- primitivas ---

    def novo_challenge(self, kind: str, **campos) -> str:
        r = self.cli.post("/internal/challenges",
                          json={"kind": kind, **campos}, headers=self.gk)
        assert r.status_code == 200, r.text
        return r.json()["challenge_id"]

    def csrf(self, url: str) -> str:
        """O csrf so existe depois do GET da tela -- e ela que o semeia."""
        r = self.cli.get(url)
        assert r.status_code == 200, r.text
        return csrf_de(r.text)

    def desafio(self, rota: str, cid: str) -> bytes:
        r = self.cli.get(f"{rota}?c={cid}")
        assert r.status_code == 200, r.text
        return base64url_to_bytes(r.json()["challenge"])

    def verify(self, rota: str, cid: str, assertion: dict, csrf: str,
               headers: dict | None = None):
        return self.cli.post(rota, json={"challenge_id": cid,
                                         "assertion": assertion, "csrf": csrf},
                             headers={**SFS, **(headers or {})})

    def resultado(self, cid: str) -> dict:
        return self.cli.get(f"/internal/challenges/{cid}/result",
                            headers=self.gk).json()

    # --- cerimonias completas ---

    def registrar_passkey(self) -> str:
        token = self.cli.app.state.bootstrap
        csrf = self.csrf(f"/register?t={token}")
        opcoes = self.cli.get(f"/register/options?t={token}")
        assert opcoes.status_code == 200, opcoes.text
        desafio = base64url_to_bytes(opcoes.json()["challenge"])
        r = self.cli.post("/register/verify",
                          json={"token": token, "csrf": csrf,
                                "credential": self.aut.registrar(desafio)},
                          headers=SFS)
        assert r.status_code == 200, r.text
        return r.json()["credential_id"]

    def aprovar_unlock(self, cid: str) -> str:
        """Toque de passkey de verdade na tela de unlock. Devolve o handle."""
        csrf = self.csrf(f"/unlock?c={cid}")
        assertion = self.aut.assinar(self.desafio("/unlock/options", cid))
        r = self.verify("/unlock/verify", cid, assertion, csrf)
        assert r.status_code == 200, r.text
        d = self.resultado(cid)
        assert d["status"] == "confirmed", d
        return d["value"]

    def aprovar_confirm(self, cid: str) -> str:
        """Toque de passkey na tela de confirmacao. Devolve o token."""
        csrf = self.csrf(f"/confirm?c={cid}")
        assertion = self.aut.assinar(self.desafio("/confirm/options", cid))
        r = self.verify("/confirm/verify", cid, assertion, csrf)
        assert r.status_code == 200, r.text
        d = self.resultado(cid)
        assert d["status"] == "confirmed", d
        return d["value"]

    def unlock(self, *, oauth_subject: str | None = SUBJECT,
               mcp_session_id: str | None = None) -> str:
        return self.aprovar_unlock(
            self.novo_challenge("unlock", oauth_subject=oauth_subject,
                                mcp_session_id=mcp_session_id))

    def confirmar(self, tool: str, args: dict) -> str:
        return self.aprovar_confirm(
            self.novo_challenge("confirm", tool=tool, args=args))

    def consumir(self, token: str, tool: str, args: dict) -> bool:
        r = self.cli.post("/internal/confirmations/consume",
                          json={"token": token, "tool": tool, "args": args},
                          headers=self.gk)
        assert r.status_code == 200, r.text
        return r.json()["ok"]

    def verificar_sessao(self, handle: str, *, oauth_subject: str = SUBJECT,
                         tool: str = "vault_read", mcp_session_id=None) -> dict:
        r = self.cli.post("/internal/sessions/verify",
                          json={"handle": handle, "tool": tool,
                                "oauth_subject": oauth_subject,
                                "mcp_session_id": mcp_session_id},
                          headers=self.gk)
        assert r.status_code == 200, r.text
        return r.json()


@pytest.fixture
def aut() -> Autenticador:
    return Autenticador()


@pytest.fixture
def fluxo(cli, aut) -> Fluxo:
    """Fluxo com uma passkey ja registrada pela rota real de /register."""
    f = Fluxo(cli, aut)
    f.registrar_passkey()
    return f


# ---------------------------------------------------------------------------
# Gateway real (middleware + AuthClient) contra o auth-service real
# ---------------------------------------------------------------------------

class _HttpxSobreASGI:
    """Faz o AuthClient REAL falar com a app REAL sem subir socket.

    Substituir o modulo httpx dentro de src.stepup.client (e nao o
    AuthClient) mantem no caminho o codigo de producao inteiro: headers,
    raise_for_status e a traducao de qualquer falha em ErroAuthService.
    """

    def __init__(self, app):
        self._transporte = httpx.ASGITransport(app=app)

    def AsyncClient(self, **kw):  # noqa: N802 -- imita a API do httpx
        return httpx.AsyncClient(transport=self._transporte, **kw)


POLICY = Policy(
    prefix="vault",
    default_level=2,                      # deny by default: tool nova = L2
    regras=(("vault_auth_*", 0), ("*_search", 1), ("*_read_note", 1)),
    rate_limit_l1=(60, 300))


class _Msg:
    def __init__(self, name, arguments):
        self.name = name
        self.arguments = arguments


class _Ctx:
    def __init__(self, tool, args):
        self.message = _Msg(tool, args)


class Gateway:
    """Middleware de producao com o AuthClient de producao."""

    UPSTREAM = {"nota": "conteudo secreto do vault"}

    def __init__(self, mw: StepUpMiddleware):
        self._mw = mw
        self.execucoes: list[tuple[str, dict]] = []

    async def chamar(self, tool: str, args: dict):
        async def call_next(ctx):
            self.execucoes.append((ctx.message.name, dict(ctx.message.arguments)))
            return dict(self.UPSTREAM)

        r = await self._mw.on_call_tool(_Ctx(tool, args), call_next)
        # nivel 0 nao passa por `_resultado`: o middleware devolve o retorno
        # do upstream cru, sem embrulho nenhum.
        if not hasattr(r, "content"):
            return r, r
        return json.loads(r.content[0].text), r

    @property
    def executou(self) -> bool:
        return bool(self.execucoes)


@pytest.fixture
def gateway(cli, monkeypatch) -> Gateway:
    monkeypatch.setattr(cliente_mod, "httpx", _HttpxSobreASGI(cli.app))
    contexto = lambda: {"oauth_subject": SUBJECT, "mcp_session_id": None}
    return Gateway(StepUpMiddleware(POLICY, AuthClient("http://authsvc", K),
                                    contexto))
