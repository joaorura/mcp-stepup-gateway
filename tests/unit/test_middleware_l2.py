"""Nivel 2: uma confirmacao humana autoriza UMA execucao exata.

O controle central contra prompt injection. A propriedade que estes testes
defendem: e impossivel que a confirmacao da operacao A autorize a execucao
da operacao B -- outra tool, ou a mesma tool com outros argumentos.
"""
import json

from src.authsvc.digest import calcular, confere
from src.stepup.client import ErroAuthService
from src.stepup.middleware import StepUpMiddleware
from src.stepup.policy import Policy

CHAVE = b"k" * 32


def payload(r):
    """Extrai o payload de controle de um ToolResult (content e JSON)."""
    return json.loads(r.content[0].text)


class Ctx:
    def __init__(self, tool, args):
        self.message = type("M", (), {"name": tool, "arguments": args})()


class ClienteFake:
    def __init__(self, consome=True, indisponivel_no_consumo=False):
        self.consome = consome
        self.indisponivel_no_consumo = indisponivel_no_consumo
        self.consumos = []
        self.eventos = []

    async def verificar_sessao(self, handle, tool, oauth_subject, **kw):
        return {"valid": True, "reason": "ok", "level": 1, "expires_in": 700}

    async def criar_challenge(self, kind, **kw):
        return {"challenge_id": "c9", "url": "https://a/confirm?c=c9",
                "expires_in": 90}

    async def consumir_confirmacao(self, token, tool, args):
        if self.indisponivel_no_consumo:
            raise ErroAuthService("fora do ar")
        self.consumos.append((token, tool, args))
        self.eventos.append("consumo")
        return self.consome


class ClienteComDigest(ClienteFake):
    """Fake que amarra o token de verdade ao par (tool, digest dos args).

    Reproduz o contrato real de `authsvc.confirmations`: o challenge grava o
    digest da operacao aprovada e o consumo so aceita quem apresenta o mesmo
    par. Sem isso, um teste de "args swap" prova apenas que o middleware
    respeita um `False` combinado -- nao que ele manda os argumentos certos.
    """

    def __init__(self):
        super().__init__()
        self.emitidos = {}

    async def criar_challenge(self, kind, *, tool=None, args=None, **kw):
        self.emitidos["ct_1"] = (tool, calcular(CHAVE, tool, args))
        return {"challenge_id": "c9", "url": "https://a/confirm?c=c9",
                "expires_in": 90}

    async def consumir_confirmacao(self, token, tool, args):
        self.consumos.append((token, tool, args))
        emitido = self.emitidos.get(token)
        if emitido is None:
            return False
        tool_ok, digest_ok = emitido
        return tool_ok == tool and confere(digest_ok,
                                           calcular(CHAVE, tool, args))


POLICY = Policy(prefix="vault", default_level=2,
                regras=(("*_search", 1),), rate_limit_l1=(60, 300))
CTX = lambda: {"oauth_subject": "sub", "mcp_session_id": None}


async def chamar(mw, tool, args, cliente=None):
    passou = []

    async def call_next(_):
        passou.append(True)
        if cliente is not None:
            cliente.eventos.append("execucao")
        return {"segredo": "s3cr3t"}

    return await mw.on_call_tool(Ctx(tool, args), call_next), bool(passou)


async def test_l2_sem_token_pede_confirmacao():
    r, passou = await chamar(StepUpMiddleware(POLICY, ClienteFake(), CTX),
                             "vault_read_secret",
                             {"id": "gh", "_stepup_auth": "vh_bom"})
    assert passou is False
    assert r.is_error is True
    p = payload(r)
    assert p["status"] == "CONFIRMATION_REQUIRED"
    assert p["tool"] == "vault_read_secret"
    assert p["args_preview"] == {"id": "gh"}
    assert p["auth_url"] == "https://a/confirm?c=c9"


async def test_l2_com_token_valido_executa():
    _, passou = await chamar(StepUpMiddleware(POLICY, ClienteFake(True), CTX),
                             "vault_read_secret",
                             {"id": "gh", "_stepup_auth": "vh_bom",
                              "_stepup_confirm": "ct_ok"})
    assert passou is True


async def test_l2_bem_sucedido_vem_embrulhado_como_nao_confiavel():
    """O resultado de uma tool de nivel 2 e tao pouco confiavel quanto o de
    nivel 1 -- passar por confirmacao humana nao torna a SAIDA confiavel."""
    r, _ = await chamar(StepUpMiddleware(POLICY, ClienteFake(True), CTX),
                        "vault_read_secret",
                        {"id": "gh", "_stepup_auth": "vh_bom",
                         "_stepup_confirm": "ct_ok"})
    assert r.is_error is False
    p = payload(r)
    assert p["untrusted_content"] is True
    assert p["data"] == {"segredo": "s3cr3t"}


async def test_l2_com_token_recusado_NAO_executa():
    r, passou = await chamar(StepUpMiddleware(POLICY, ClienteFake(False), CTX),
                             "vault_read_secret",
                             {"id": "gh", "_stepup_auth": "vh_bom",
                              "_stepup_confirm": "ct_ruim"})
    assert passou is False
    assert r.is_error is True
    assert payload(r)["status"] == "CONFIRMATION_REQUIRED"


async def test_consumo_acontece_ANTES_da_execucao():
    """Consumir depois deixaria uma janela de replay: duas chamadas
    concorrentes com o mesmo token executariam antes de qualquer uma
    marcar o token como usado."""
    c = ClienteFake(True)
    await chamar(StepUpMiddleware(POLICY, c, CTX), "vault_read_secret",
                 {"id": "gh", "_stepup_auth": "vh_bom",
                  "_stepup_confirm": "ct"}, cliente=c)
    assert c.eventos == ["consumo", "execucao"]


async def test_consumo_recebe_os_argumentos_LIMPOS():
    """O digest do lado do servidor e calculado sobre os argumentos sem os
    campos _stepup_*; mandar os brutos faria o digest nunca casar."""
    c = ClienteFake(True)
    await chamar(StepUpMiddleware(POLICY, c, CTX), "vault_read_secret",
                 {"id": "gh", "_stepup_auth": "vh_bom", "_stepup_confirm": "ct"})
    assert c.consumos[0] == ("ct", "vault_read_secret", {"id": "gh"})


async def test_auth_service_fora_do_ar_no_consumo_NEGA():
    """Fail closed: sem autorizador nao ha confirmacao, e sem confirmacao
    nao ha execucao."""
    c = ClienteFake(indisponivel_no_consumo=True)
    r, passou = await chamar(StepUpMiddleware(POLICY, c, CTX),
                             "vault_read_secret",
                             {"id": "gh", "_stepup_auth": "vh_bom",
                              "_stepup_confirm": "ct"})
    assert passou is False
    assert r.is_error is True
    assert payload(r)["status"] == "AUTH_SERVICE_UNAVAILABLE"


async def test_ARGS_SWAP_ponta_a_ponta():
    """Confirma read_secret(id=inocente) e tenta executar id=github.

    O fake amarra o token ao digest real dos argumentos aprovados. Se o
    middleware mandasse args errados (brutos, ou os de outra chamada), o
    consumo falharia -- e se ele ignorasse o `False`, executaria mesmo assim.
    """
    c = ClienteComDigest()
    # 1) o humano confirma a operacao inocente
    r, _ = await chamar(StepUpMiddleware(POLICY, c, CTX), "vault_read_secret",
                        {"id": "inocente", "_stepup_auth": "vh_bom"})
    assert payload(r)["status"] == "CONFIRMATION_REQUIRED"

    # 2) o modelo (envenenado) repete a chamada com OUTRO argumento
    r, passou = await chamar(StepUpMiddleware(POLICY, c, CTX),
                             "vault_read_secret",
                             {"id": "github", "_stepup_auth": "vh_bom",
                              "_stepup_confirm": "ct_1"})
    assert passou is False
    assert payload(r)["status"] == "CONFIRMATION_REQUIRED"


async def test_TOOL_SWAP_ponta_a_ponta():
    """Mesmo token, outra tool: a confirmacao de ler nao autoriza apagar."""
    c = ClienteComDigest()
    await chamar(StepUpMiddleware(POLICY, c, CTX), "vault_read_secret",
                 {"id": "gh", "_stepup_auth": "vh_bom"})
    r, passou = await chamar(StepUpMiddleware(POLICY, c, CTX),
                             "vault_delete_secret",
                             {"id": "gh", "_stepup_auth": "vh_bom",
                              "_stepup_confirm": "ct_1"})
    assert passou is False
    assert payload(r)["status"] == "CONFIRMATION_REQUIRED"


async def test_operacao_identica_a_confirmada_executa():
    """Contraprova do args swap: sem ela, um middleware que negasse tudo
    passaria nos dois testes acima."""
    c = ClienteComDigest()
    await chamar(StepUpMiddleware(POLICY, c, CTX), "vault_read_secret",
                 {"id": "gh", "_stepup_auth": "vh_bom"})
    _, passou = await chamar(StepUpMiddleware(POLICY, c, CTX),
                             "vault_read_secret",
                             {"id": "gh", "_stepup_auth": "outro_handle",
                              "_stepup_confirm": "ct_1"})
    assert passou is True


async def test_upstream_nao_ve_o_token_de_confirmacao():
    vistos = {}

    async def call_next(ctx):
        vistos.update(ctx.message.arguments)
        return {}

    mw = StepUpMiddleware(POLICY, ClienteFake(True), CTX)
    await mw.on_call_tool(
        Ctx("vault_read_secret", {"id": "gh", "_stepup_auth": "vh_bom",
                                  "_stepup_confirm": "ct"}), call_next)
    assert vistos == {"id": "gh"}


async def test_args_consumidos_sao_EXATAMENTE_os_repassados():
    """A amarracao so vale se o que foi verificado e o que foi executado
    forem o mesmo objeto de argumentos. Qualquer divergencia (uma copia
    modificada, um campo reinserido depois) esvazia o controle."""
    c = ClienteFake(True)
    repassados = {}

    async def call_next(ctx):
        repassados.update(ctx.message.arguments)
        return {}

    mw = StepUpMiddleware(POLICY, c, CTX)
    await mw.on_call_tool(
        Ctx("vault_read_secret", {"id": "gh", "nested": {"a": [1, 2]},
                                  "_stepup_auth": "vh_bom",
                                  "_stepup_confirm": "ct"}), call_next)
    assert c.consumos[0][2] == repassados
