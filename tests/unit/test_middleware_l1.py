import json

import pytest
from fastmcp.tools.base import Tool

from src.stepup.client import ErroAuthService
from src.stepup.middleware import StepUpMiddleware
from src.stepup.policy import Policy


def payload(r):
    """Extrai o payload de controle de um ToolResult (content e sempre JSON).

    on_call_tool devolve ToolResult, nao dict puro -- ver middleware.py
    `_resultado`. O SDK MCP exige algo com `.to_mcp_result()`; um dict
    faria a URL de unlock nunca chegar no modelo (AttributeError virando
    erro generico).
    """
    return json.loads(r.content[0].text)


class Ctx:
    def __init__(self, tool, args):
        self.message = type("M", (), {"name": tool, "arguments": args})()


class ClienteFake:
    def __init__(self, valido=True, indisponivel=False):
        self.valido, self.indisponivel = valido, indisponivel
        self.recebidos = []

    async def verificar_sessao(self, handle, tool, oauth_subject, **kw):
        if self.indisponivel:
            raise ErroAuthService("fora do ar")
        self.recebidos.append((handle, tool))
        return {"valid": self.valido, "reason": "ok" if self.valido else "expired",
                "level": 1, "expires_in": 700}

    async def criar_challenge(self, kind, **kw):
        return {"challenge_id": "c1", "url": "https://a/unlock?c=c1",
                "expires_in": 120}


POLICY = Policy(prefix="vault", default_level=2,
                regras=(("*_status", 0), ("*_search", 1)),
                rate_limit_l1=(60, 300))
CTX = lambda: {"oauth_subject": "sub", "mcp_session_id": None}


async def chamar(mw, tool, args):
    passou = []

    async def call_next(_):
        passou.append(True)
        return {"resultado": "ok"}

    r = await mw.on_call_tool(Ctx(tool, args), call_next)
    return r, bool(passou)


async def test_nivel_0_passa_sem_handle():
    mw = StepUpMiddleware(POLICY, ClienteFake(), CTX)
    _, passou = await chamar(mw, "vault_status", {})
    assert passou is True


async def test_nivel_1_sem_handle_devolve_AUTH_REQUIRED():
    mw = StepUpMiddleware(POLICY, ClienteFake(), CTX)
    r, passou = await chamar(mw, "obsidian_search", {"query": "x"})
    assert passou is False
    assert r.is_error is True
    p = payload(r)
    assert p["status"] == "AUTH_REQUIRED"
    assert p["auth_url"]


async def test_nivel_1_com_handle_valido_passa():
    mw = StepUpMiddleware(POLICY, ClienteFake(valido=True), CTX)
    _, passou = await chamar(mw, "obsidian_search",
                             {"query": "x", "_stepup_auth": "vh_bom"})
    assert passou is True


async def test_nivel_1_com_handle_expirado_e_barrado():
    mw = StepUpMiddleware(POLICY, ClienteFake(valido=False), CTX)
    r, passou = await chamar(mw, "obsidian_search",
                             {"query": "x", "_stepup_auth": "vh_velho"})
    assert passou is False
    assert payload(r)["status"] == "AUTH_REQUIRED"


async def test_upstream_nunca_ve_os_campos_stepup():
    vistos = {}

    async def call_next(ctx):
        vistos.update(ctx.message.arguments)
        return {}

    mw = StepUpMiddleware(POLICY, ClienteFake(), CTX)
    await mw.on_call_tool(
        Ctx("obsidian_search", {"query": "x", "_stepup_auth": "vh_bom"}),
        call_next)
    assert vistos == {"query": "x"}


async def test_tool_desconhecida_cai_em_nivel_2():
    mw = StepUpMiddleware(POLICY, ClienteFake(), CTX)
    r, passou = await chamar(mw, "tool_nova_do_upstream",
                             {"_stepup_auth": "vh_bom"})
    assert passou is False
    assert payload(r)["status"] == "CONFIRMATION_REQUIRED"


async def test_auth_service_fora_do_ar_NEGA():
    """Fail closed: sem autorizador, ninguem passa."""
    mw = StepUpMiddleware(POLICY, ClienteFake(indisponivel=True), CTX)
    r, passou = await chamar(mw, "obsidian_search",
                             {"query": "x", "_stepup_auth": "vh_bom"})
    assert passou is False
    assert payload(r)["status"] == "AUTH_SERVICE_UNAVAILABLE"


async def test_resultado_l1_vem_embrulhado_como_nao_confiavel():
    mw = StepUpMiddleware(POLICY, ClienteFake(), CTX)
    r, _ = await chamar(mw, "obsidian_search",
                        {"query": "x", "_stepup_auth": "vh_bom"})
    assert r.is_error is False
    assert "untrusted" in str(r).lower()
    assert payload(r)["untrusted_content"] is True


async def test_on_list_tools_injeta_stepup_auth_em_tool_nivel_1():
    """Usa o Tool real do fastmcp: ele expoe `.parameters`, nao
    `.inputSchema` -- e a via pela qual o schema chega ao list_tools do
    protocolo. Testar com o objeto real evita reintroduzir um no-op
    silencioso."""
    original = Tool(name="obsidian_search",
                    parameters={"type": "object", "properties": {}})

    async def call_next(_):
        return [original]

    mw = StepUpMiddleware(POLICY, ClienteFake(), CTX)
    tools = await mw.on_list_tools(object(), call_next)

    assert len(tools) == 1
    devolvida = tools[0]
    assert "_stepup_auth" in devolvida.parameters["properties"]
    # o registry compartilhado nao pode ser mutado: a tool original que
    # call_next devolveu fica intacta.
    assert "_stepup_auth" not in original.parameters["properties"]
    assert devolvida is not original


async def test_on_list_tools_nao_mexe_em_tool_nivel_0():
    original = Tool(name="vault_status",
                    parameters={"type": "object", "properties": {}})

    async def call_next(_):
        return [original]

    mw = StepUpMiddleware(POLICY, ClienteFake(), CTX)
    tools = await mw.on_list_tools(object(), call_next)

    assert tools[0] is original
    assert "_stepup_auth" not in original.parameters["properties"]
