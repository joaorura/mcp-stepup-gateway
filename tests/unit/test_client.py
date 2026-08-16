import httpx
import pytest
import respx
from src.stepup.client import AuthClient, ErroAuthService

BASE = "http://auth:9000"


@pytest.fixture
def c():
    return AuthClient(BASE, "k")


@respx.mock
async def test_envia_a_chave_do_gateway(c):
    rota = respx.post(f"{BASE}/internal/challenges").mock(
        return_value=httpx.Response(200, json={"challenge_id": "c1",
                                               "url": "u", "expires_in": 120}))
    await c.criar_challenge("unlock")
    assert rota.calls[0].request.headers["X-Gateway-Key"] == "k"


@respx.mock
async def test_verificar_sessao_devolve_o_corpo(c):
    respx.post(f"{BASE}/internal/sessions/verify").mock(
        return_value=httpx.Response(200, json={"valid": True, "reason": "ok",
                                               "level": 1, "expires_in": 800}))
    assert (await c.verificar_sessao("vh_1", "t", "sub"))["valid"] is True


@respx.mock
async def test_consumir_confirmacao_devolve_bool(c):
    respx.post(f"{BASE}/internal/confirmations/consume").mock(
        return_value=httpx.Response(200, json={"ok": False}))
    assert await c.consumir_confirmacao("ct_1", "t", {}) is False


@respx.mock
async def test_erro_http_vira_ErroAuthService(c):
    respx.post(f"{BASE}/internal/sessions/verify").mock(
        return_value=httpx.Response(500, text="boom"))
    with pytest.raises(ErroAuthService):
        await c.verificar_sessao("vh_1", "t", "sub")


@respx.mock
async def test_timeout_vira_ErroAuthService(c):
    respx.post(f"{BASE}/internal/sessions/verify").mock(
        side_effect=httpx.ConnectTimeout("timeout"))
    with pytest.raises(ErroAuthService):
        await c.verificar_sessao("vh_1", "t", "sub")


@respx.mock
async def test_json_valido_mas_com_forma_errada_vira_ErroAuthService(c):
    respx.post(f"{BASE}/internal/sessions/verify").mock(
        return_value=httpx.Response(200, json=[1, 2, 3]))
    with pytest.raises(ErroAuthService):
        await c.verificar_sessao("vh_1", "t", "sub")
