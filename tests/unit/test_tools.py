import pytest
from src.stepup import tools


class ClienteFake:
    def __init__(self):
        self.resultados = {}
        self.criados = []

    async def criar_challenge(self, kind, **kw):
        self.criados.append((kind, kw))
        return {"challenge_id": "c1", "url": "https://a/unlock?c=c1",
                "expires_in": 120}

    async def resultado(self, cid):
        return self.resultados.get(cid, {"status": "pending"})

    async def verificar_sessao(self, handle, tool, oauth_subject, **kw):
        return {"valid": handle == "vh_bom", "reason": "ok",
                "level": 1, "expires_in": 700}


@pytest.fixture
def c():
    return ClienteFake()


CTX = lambda: {"oauth_subject": "sub", "mcp_session_id": None}


async def test_unlock_devolve_url_e_instrucao(c):
    r = await tools._unlock(c, CTX)
    assert r["status"] == "AUTH_REQUIRED"
    assert r["auth_url"] == "https://a/unlock?c=c1"
    assert r["next_step"] == "auth_check"
    assert "passkey" in r["instructions"].lower()


async def test_instrucao_nunca_pede_senha_ou_codigo(c):
    """A LLM nao pode ser ensinada a coletar credencial (§26 da spec)."""
    texto = (await tools._unlock(c, CTX))["instructions"].lower()
    assert "senha" not in texto
    assert "codigo" not in texto


async def test_check_pendente(c):
    assert (await tools._check(c, "c1"))["authenticated"] is False


async def test_check_confirmado_entrega_o_handle(c):
    c.resultados["c1"] = {"status": "confirmed", "value": "vh_bom"}
    r = await tools._check(c, "c1")
    assert (r["authenticated"], r["auth_handle"]) == (True, "vh_bom")


async def test_check_confirmado_com_value_de_tipo_errado_nao_explode(c):
    """value presente mas nao-string (dict malformado) nao pode virar AttributeError."""
    c.resultados["c1"] = {"status": "confirmed", "value": 123}
    r = await tools._check(c, "c1")
    assert r["authenticated"] is False


async def test_status_com_handle_valido(c):
    r = await tools._status(c, "vh_bom", CTX)
    assert (r["authenticated"], r["expires_in"]) == (True, 700)


async def test_status_sem_handle_nao_explode(c):
    assert (await tools._status(c, None, CTX))["authenticated"] is False
