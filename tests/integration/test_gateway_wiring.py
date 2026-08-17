"""Prova que `src/gateway_main.py::build()` liga StepUpMiddleware,
AllowlistMiddleware, GoogleProvider e `tools.registrar` num servidor de
verdade -- nao so que cada peca funciona isolada (isso ja e coberto por
tests/unit/*, incluindo tests/unit/test_middleware_protocolo.py, que fez o
mesmo tipo de prova para StepUpMiddleware sozinho).

Este e exatamente o ponto que ja produziu 2 bugs silenciosos nas Tasks
15/16 (dict puro sem `.to_mcp_result()`, outputSchema nao zerado) -- os
dois so apareceram quando alguem rodou o protocolo MCP de verdade, nao
quando as pecas foram chamadas isoladas com fakes. Este arquivo faz a
mesma coisa contra `build()`, que e o PRIMEIRO lugar onde as pecas sao
montadas juntas para producao.

Design:
  - Backend real, FastMCP `run(transport="http")` numa thread separada --
    nao um fake em memoria -- para que `create_proxy` monte um
    `StreamableHttpTransport` de verdade (o mesmo caminho de producao),
    nao um atalho que só existe em teste.
  - `AuthClient` substituido por um stub sem rede (`ClienteAuthFake`) --
    testar contra o auth-service real e responsabilidade de
    tests/unit/test_api_interna.py e tests/unit/test_api_publica.py, nao
    deste arquivo.
  - `get_access_token` (de fastmcp.server.dependencies) e monkeypatchado no
    modulo `src.gateway_main` para simular identidades OAuth diferentes.
    Isso funciona porque o cliente MCP usado aqui e `fastmcp.Client(mcp)`
    em memoria: o transporte in-memory nunca atravessa a camada ASGI onde
    o `GoogleProvider` de fato aplicaria o handshake OAuth, entao a unica
    fonte de identidade que os middlewares enxergam e o que
    `get_access_token()` devolve. Isto prova a logica de
    Allowlist/StepUp; NAO prova o handshake OAuth do Google em si (fora de
    escopo -- GoogleProvider e biblioteca de terceiro).
"""
import asyncio
import socket
import threading
import time

import pytest
from fastmcp import Client, FastMCP

import src.gateway_main as gm

EMAIL_DONO = "dono@example.com"
CHAMADAS_UPSTREAM: list[tuple[str, str]] = []


def _porta_livre() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _espera_porta(host: str, port: int, timeout: float = 10.0) -> None:
    fim = time.monotonic() + timeout
    while time.monotonic() < fim:
        try:
            with socket.create_connection((host, port), timeout=0.5):
                return
        except OSError:
            time.sleep(0.1)
    raise TimeoutError(f"backend de teste nao subiu em {host}:{port}")


@pytest.fixture(scope="module")
def backend_url() -> str:
    """Backend FastMCP real (HTTP, numa thread) com uma tool L1-like
    (`obsidian_search`) e uma L2-like (`obsidian_write_note`, escrita)."""
    porta = _porta_livre()
    backend = FastMCP("backend-teste")

    @backend.tool
    def obsidian_search(query: str) -> str:
        CHAMADAS_UPSTREAM.append(("obsidian_search", query))
        return f"resultado real para {query}"

    @backend.tool
    def obsidian_write_note(titulo: str, texto: str) -> str:
        CHAMADAS_UPSTREAM.append(("obsidian_write_note", titulo))
        return f"escrito: {titulo}"

    thread = threading.Thread(
        target=lambda: backend.run(
            transport="http", host="127.0.0.1", port=porta,
            stateless_http=True, show_banner=False),
        daemon=True)
    thread.start()
    _espera_porta("127.0.0.1", porta)
    yield f"http://127.0.0.1:{porta}/mcp"


class ClienteAuthFake:
    """Stub de AuthClient, mesma interface de src.stepup.client.AuthClient,
    sem rede -- so `vh_bom`/`ct_ok` sao validos."""

    def __init__(self) -> None:
        self.chamadas_verificar: list[tuple[str, str]] = []

    async def verificar_sessao(self, handle, tool, oauth_subject, **kw) -> dict:
        self.chamadas_verificar.append((handle, tool))
        valido = handle == "vh_bom"
        return {"valid": valido, "reason": "ok" if valido else "invalid",
                "level": 1, "expires_in": 700}

    async def criar_challenge(self, kind, **kw) -> dict:
        return {"challenge_id": "c1", "url": "https://a/unlock?c=c1",
                "expires_in": 120}

    async def consumir_confirmacao(self, token, tool, args) -> bool:
        return token == "ct_ok"

    async def resultado(self, challenge_id) -> dict:
        return {"status": "confirmed", "value": "vh_bom"}


def _identidade(email: str = EMAIL_DONO, verified: bool = True, sub: str = "sub-123"):
    class _Token:
        claims = {"email": email, "email_verified": verified, "sub": sub}
    return _Token()


@pytest.fixture
def cliente_fake(monkeypatch) -> ClienteAuthFake:
    fake = ClienteAuthFake()
    monkeypatch.setattr(gm, "AuthClient", lambda *a, **k: fake)
    return fake


@pytest.fixture
def gateway(monkeypatch, tmp_path, backend_url, cliente_fake):
    """`gm.build()` de verdade, com env minima e a policy L1/L2 deste teste."""
    CHAMADAS_UPSTREAM.clear()
    policy_path = tmp_path / "policy.yaml"
    policy_path.write_text(
        "prefix: vault\n"
        "default_level: 2\n"
        "rules:\n"
        "  - { match: vault_auth_unlock, level: 0 }\n"
        "  - { match: vault_auth_check,  level: 0 }\n"
        "  - { match: vault_auth_status, level: 0 }\n"
        "  - { match: obsidian_search,     level: 1 }\n"
        "  - { match: obsidian_write_note, level: 2 }\n",
        encoding="utf-8")
    monkeypatch.setenv("GOOGLE_CLIENT_ID", "x")
    monkeypatch.setenv("GOOGLE_CLIENT_SECRET", "x")
    monkeypatch.setenv("PUBLIC_BASE_URL", "https://example.com")
    monkeypatch.setenv("AUTH_SERVICE_URL", "http://auth-service:9000")
    monkeypatch.setenv("POLICY_PATH", str(policy_path))
    monkeypatch.setenv("GATEWAY_KEY", "x")
    monkeypatch.setenv("BACKEND_URL", backend_url)
    monkeypatch.setenv("BACKEND_BEARER_TOKEN", "x")
    monkeypatch.setenv("ALLOWED_EMAILS", EMAIL_DONO)
    monkeypatch.setenv("LOG_DIR", str(tmp_path / "logs"))
    monkeypatch.setattr(gm, "get_access_token", lambda: _identidade())
    return gm.build()


# --------------------------- tools L0 ---------------------------

async def test_tools_l0_registradas_e_chamaveis(gateway):
    async with Client(gateway) as client:
        tools = await client.list_tools()
        nomes = {t.name for t in tools}
        assert {"vault_auth_unlock", "vault_auth_check", "vault_auth_status"} <= nomes

        r = await client.call_tool("vault_auth_unlock", {}, raise_on_error=False)
        assert r.is_error is False


# --------------------- schema _stepup_* injetado ---------------------

async def test_schema_stepup_aparece_so_em_tool_protegida(gateway):
    async with Client(gateway) as client:
        tools = {t.name: t for t in await client.list_tools()}

    l1 = tools["obsidian_search"].inputSchema
    assert "_stepup_auth" in l1["properties"]
    assert "_stepup_auth" in l1["required"]

    l2 = tools["obsidian_write_note"].inputSchema
    assert "_stepup_auth" in l2["properties"]
    assert "_stepup_confirm" in l2["properties"]

    l0 = tools["vault_auth_unlock"].inputSchema
    assert "_stepup_auth" not in (l0.get("properties") or {})


# --------------------- handle ausente: nunca alcanca upstream ---------------------

async def test_chamada_sem_handle_nao_alcanca_upstream(gateway):
    assert CHAMADAS_UPSTREAM == []
    async with Client(gateway) as client:
        r = await client.call_tool("obsidian_search", {"query": "segredo"},
                                   raise_on_error=False)
    assert r.is_error is True
    corpo = r.content[0].text
    assert "AUTH_REQUIRED" in corpo
    # a prova real: o upstream nunca rodou -- nao so que a resposta "parece"
    # um bloqueio.
    assert CHAMADAS_UPSTREAM == []


# --------------------- handle valido: executa e sobrevive no envelope ---------------------

async def test_chamada_com_handle_valido_executa_e_upstream_sobrevive(
        gateway, cliente_fake):
    async with Client(gateway) as client:
        r = await client.call_tool(
            "obsidian_search", {"query": "abc", "_stepup_auth": "vh_bom"},
            raise_on_error=False)
    assert r.is_error is False
    corpo = r.content[0].text
    assert "untrusted_content" in corpo
    assert "resultado real para abc" in corpo
    assert CHAMADAS_UPSTREAM == [("obsidian_search", "abc")]
    assert cliente_fake.chamadas_verificar == [("vh_bom", "obsidian_search")]


# --------------------- allowlist: tools/list e tools/call ---------------------

async def test_allowlist_bloqueia_email_fora_da_lista_no_list_tools(
        gateway, monkeypatch):
    monkeypatch.setattr(gm, "get_access_token",
                        lambda: _identidade(email="intruso@evil.com"))
    with pytest.raises(Exception):
        async with Client(gateway) as client:
            await client.list_tools()


async def test_allowlist_bloqueia_email_fora_da_lista_no_call_tool(
        gateway, monkeypatch):
    monkeypatch.setattr(gm, "get_access_token",
                        lambda: _identidade(email="intruso@evil.com"))
    with pytest.raises(Exception):
        async with Client(gateway) as client:
            await client.call_tool("vault_auth_unlock", {})
    # allowlist barra ANTES de qualquer coisa alcancar o upstream.
    assert CHAMADAS_UPSTREAM == []


async def test_allowlist_bloqueia_email_nao_verificado(gateway, monkeypatch):
    monkeypatch.setattr(
        gm, "get_access_token",
        lambda: _identidade(email=EMAIL_DONO, verified=False))
    with pytest.raises(Exception):
        async with Client(gateway) as client:
            await client.list_tools()


async def test_allowlist_permite_identidade_valida(gateway):
    """Baseline -- garante que os testes de bloqueio acima nao estao
    passando so porque QUALQUER coisa falharia."""
    async with Client(gateway) as client:
        tools = await client.list_tools()
    assert len(tools) > 0
