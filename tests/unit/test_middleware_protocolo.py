"""Prova que StepUpMiddleware funciona pelo protocolo MCP de verdade.

Os testes de test_middleware_l1.py chamam on_call_tool/on_list_tools
diretamente com fakes -- provam a logica de decisao, mas nao provam que o
valor devolvido e algo que o SDK MCP aceita. Foi exatamente esse o buraco
que deixou passar um bug real: on_call_tool devolvia dict puro, que nao tem
`.to_mcp_result()`; o handler MCP (`_call_tool_mcp`) chama esse metodo
incondicionalmente, entao toda resposta (AUTH_REQUIRED, CONFIRMATION_REQUIRED,
AUTH_SERVICE_UNAVAILABLE, e ate o resultado embrulhado de sucesso) vira
AttributeError -> erro generico, e a URL de unlock nunca chega no modelo.

Aqui sobe um FastMCP de verdade com o middleware anexado, e usa fastmcp.Client
(transporte in-memory, sem HTTP/subprocess) pra disparar tools/call reais e
inspecionar o CallToolResult que volta -- o mesmo caminho que
`_call_tool_mcp` -> `mcp.server.lowlevel.Server` -> `mcp.client.session`
percorre em producao. Isso tambem pega um segundo problema que so aparece
nesse caminho: tools tipadas (`-> str`) ganham outputSchema automatico, e
tanto o servidor quanto o cliente MCP validam structuredContent contra ELE --
nosso envelope de controle nunca bate, entao sem zerar outputSchema em
on_list_tools pra tools protegidas, toda resposta seria rejeitada com
"outputSchema defined but no structured output returned" mesmo com o
ToolResult correto.
"""
import json

from fastmcp import Client, FastMCP

from src.stepup.client import ErroAuthService
from src.stepup.middleware import StepUpMiddleware
from src.stepup.policy import Policy

POLICY = Policy(prefix="vault", default_level=2,
                regras=(("*_status", 0), ("*_search", 1)),
                rate_limit_l1=(60, 300))
CTX = lambda: {"oauth_subject": "sub", "mcp_session_id": None}


class ClienteFake:
    def __init__(self, valido=True, indisponivel=False, consome=True):
        self.valido, self.indisponivel = valido, indisponivel
        self.consome = consome

    async def verificar_sessao(self, handle, tool, oauth_subject, **kw):
        if self.indisponivel:
            raise ErroAuthService("fora do ar")
        return {"valid": self.valido, "reason": "ok" if self.valido else "expired",
                "level": 1, "expires_in": 700}

    async def criar_challenge(self, kind, **kw):
        return {"challenge_id": "c1", "url": "https://a/unlock?c=c1",
                "expires_in": 120}

    async def consumir_confirmacao(self, token, tool, args):
        return self.consome


def _servidor(cliente=None) -> FastMCP:
    mcp = FastMCP("teste-stepup")

    @mcp.tool
    def vault_status() -> str:
        return "status ok"

    @mcp.tool
    def obsidian_search(query: str) -> str:
        return f"resultado real para {query}"

    @mcp.tool
    def vault_delete(id: str) -> str:
        return "apagado de verdade"

    mcp.add_middleware(StepUpMiddleware(POLICY, cliente or ClienteFake(), CTX))
    return mcp


async def test_auth_required_chega_legivel_pelo_protocolo():
    """O bug original: dict puro virava AttributeError generico. Aqui a URL
    de unlock precisa estar no texto que o cliente recebe."""
    async with Client(_servidor()) as client:
        r = await client.call_tool("obsidian_search", {"query": "x"},
                                   raise_on_error=False)

    assert r.is_error is True
    corpo = json.loads(r.content[0].text)
    assert corpo["status"] == "AUTH_REQUIRED"
    assert corpo["auth_url"] == "https://a/unlock?c=c1"
    assert "instructions" in corpo


async def test_resultado_l1_bem_sucedido_chega_com_dado_real_embrulhado():
    """Com handle valido, o resultado de verdade do upstream (nao um
    placeholder) precisa sobreviver dentro do envelope de untrusted-data."""
    async with Client(_servidor()) as client:
        r = await client.call_tool(
            "obsidian_search", {"query": "x", "_stepup_auth": "vh_bom"},
            raise_on_error=False)

    assert r.is_error is False
    corpo = json.loads(r.content[0].text)
    assert corpo["untrusted_content"] is True
    assert "resultado real para x" in json.dumps(corpo["data"])


async def test_tool_nivel_0_no_protocolo_real_fica_intocada():
    async with Client(_servidor()) as client:
        r = await client.call_tool("vault_status", {}, raise_on_error=False)

    assert r.is_error is False
    assert r.data == "status ok"


async def test_confirmation_required_no_protocolo_real():
    async with Client(_servidor()) as client:
        r = await client.call_tool(
            "vault_delete", {"id": "x", "_stepup_auth": "vh_bom"},
            raise_on_error=False)

    assert r.is_error is True
    corpo = json.loads(r.content[0].text)
    assert corpo["status"] == "CONFIRMATION_REQUIRED"
    assert corpo["tool"] == "vault_delete"


async def test_l2_confirmado_executa_e_chega_embrulhado_no_protocolo_real():
    """A execucao de nivel 2 percorre exatamente o caminho que quebrou na
    Task 15: o resultado do upstream volta dentro do nosso envelope, e o
    envelope precisa sobreviver a `to_mcp_result()` e a validacao de
    structuredContent nas duas pontas."""
    async with Client(_servidor()) as client:
        r = await client.call_tool(
            "vault_delete", {"id": "x", "_stepup_auth": "vh_bom",
                             "_stepup_confirm": "ct_ok"},
            raise_on_error=False)

    assert r.is_error is False
    corpo = json.loads(r.content[0].text)
    assert corpo["untrusted_content"] is True
    assert "apagado de verdade" in json.dumps(corpo["data"])


async def test_l2_com_confirmacao_recusada_no_protocolo_real():
    """Token recusado (expirado, ja usado ou de outra operacao): a tool NAO
    roda e o modelo recebe um novo pedido de confirmacao legivel."""
    async with Client(_servidor(ClienteFake(consome=False))) as client:
        r = await client.call_tool(
            "vault_delete", {"id": "x", "_stepup_auth": "vh_bom",
                             "_stepup_confirm": "ct_de_outra_operacao"},
            raise_on_error=False)

    assert r.is_error is True
    corpo = json.loads(r.content[0].text)
    assert corpo["status"] == "CONFIRMATION_REQUIRED"
    assert "apagado de verdade" not in r.content[0].text


async def test_auth_service_indisponivel_no_protocolo_real():
    """Fail closed precisa sobreviver ao percurso completo do protocolo."""
    async with Client(_servidor(ClienteFake(indisponivel=True))) as client:
        r = await client.call_tool(
            "obsidian_search", {"query": "x", "_stepup_auth": "vh_bom"},
            raise_on_error=False)

    assert r.is_error is True
    corpo = json.loads(r.content[0].text)
    assert corpo["status"] == "AUTH_SERVICE_UNAVAILABLE"


async def test_schema_anunciado_de_tool_protegida_nao_tem_output_schema():
    """Sem isso, o proprio servidor MCP rejeita nosso envelope de controle
    porque nao bate com o outputSchema (ex: {"result": <str>}) que o SDK
    gera automaticamente pra uma tool com retorno tipado."""
    async with Client(_servidor()) as client:
        tools = await client.list_tools()

    por_nome = {t.name: t for t in tools}
    assert por_nome["obsidian_search"].outputSchema is None
    assert por_nome["vault_delete"].outputSchema is None
    # nivel 0 nao e mexido: mantem o outputSchema natural da tool.
    assert por_nome["vault_status"].outputSchema is not None
