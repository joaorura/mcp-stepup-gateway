import re
from concurrent.futures import ThreadPoolExecutor

import pytest
from fastapi.testclient import TestClient

from src.authsvc.api import AppConfig, criar_app
from src.authsvc import confirmations, digest, sessions, webauthn_svc as wsvc

CHAVE = "k"
DIGEST_KEY = b"k" * 32


@pytest.fixture
def cli(tmp_path):
    return TestClient(criar_app(AppConfig(
        db=str(tmp_path / "t.db"), rp_id="auth.exemplo.net", rp_name="Vault",
        origin="https://auth.exemplo.net", gateway_key=CHAVE,
        digest_key=DIGEST_KEY, purge_on_start=True)))


H = {"X-Gateway-Key": CHAVE}


def _csrf_de(corpo: str) -> str:
    m = re.search(r'data-csrf="([^"]+)"', corpo)
    assert m, "csrf nao encontrado no HTML"
    return m.group(1)


# ---------------------------------------------------------------------------
# Testes do brief (Step 1 do task-13-brief.md)
# ---------------------------------------------------------------------------

def test_rota_publica_nao_aceita_chave_de_gateway(cli):
    """A chave interna nao pode virar bypass de nada no lado publico."""
    r = cli.get("/unlock?c=inexistente", headers={"X-Gateway-Key": "k"})
    assert r.status_code == 404


def test_unlock_com_challenge_inexistente_e_404(cli):
    assert cli.get("/unlock?c=nao_existe").status_code == 404


def test_headers_de_seguranca_em_toda_pagina(cli):
    r = cli.get("/unlock?c=nao_existe")
    assert r.headers["X-Frame-Options"] == "DENY"
    assert "default-src 'self'" in r.headers["Content-Security-Policy"]
    assert r.headers["Referrer-Policy"] == "no-referrer"


def test_verify_sem_csrf_e_403(cli):
    assert cli.post("/unlock/verify",
                    json={"challenge_id": "x", "assertion": {}}).status_code == 403


def test_verify_com_origem_estranha_e_403(cli):
    r = cli.post("/unlock/verify",
                 json={"challenge_id": "x", "assertion": {}, "csrf": "y"},
                 headers={"Origin": "https://malicioso.example"})
    assert r.status_code == 403


def test_tela_de_confirm_mostra_a_tool_e_os_argumentos(cli, monkeypatch):
    """O texto que o humano le vem do SERVIDOR, nunca da LLM (§14 da spec)."""
    cid = cli.post("/internal/challenges",
                   json={"kind": "confirm", "tool": "obsidian_write_note",
                         "args": {"path": "notas/x.md"}},
                   headers={"X-Gateway-Key": "k"}).json()["challenge_id"]
    corpo = cli.get(f"/confirm?c={cid}").text
    assert "obsidian_write_note" in corpo
    assert "notas/x.md" in corpo


def test_argumentos_sao_escapados_no_html(cli):
    """Injecao de HTML pelos argumentos da tool nao pode alterar a tela que
    o humano usa para decidir."""
    cid = cli.post("/internal/challenges",
                   json={"kind": "confirm", "tool": "t",
                         "args": {"x": "<script>alert(1)</script>"}},
                   headers={"X-Gateway-Key": "k"}).json()["challenge_id"]
    corpo = cli.get(f"/confirm?c={cid}").text
    assert "<script>alert(1)</script>" not in corpo
    assert "&lt;script&gt;" in corpo


def test_registro_sem_bootstrap_token_e_403(cli):
    assert cli.get("/register").status_code == 403


# ---------------------------------------------------------------------------
# Extensao: fluxo completo de unlock (options + verify)
# ---------------------------------------------------------------------------

def _cria_challenge_unlock(cli) -> str:
    return cli.post("/internal/challenges", json={"kind": "unlock"},
                    headers=H).json()["challenge_id"]


def test_unlock_options_sem_passkey_registrada_e_409(cli):
    cid = _cria_challenge_unlock(cli)
    assert cli.get(f"/unlock/options?c={cid}").status_code == 409


def test_unlock_options_com_challenge_inexistente_e_404(cli):
    assert cli.get("/unlock/options?c=nao_existe").status_code == 404


def _registra_credencial(cli, cred_id="AAAA"):
    conn = cli.app.state.conn
    conn.execute(
        "INSERT INTO credentials (credential_id, public_key, sign_count,"
        " created_at) VALUES (?, X'00', 0, 1)", (cred_id,))


def test_unlock_options_devolve_allow_credentials(cli):
    _registra_credencial(cli)
    cid = _cria_challenge_unlock(cli)
    r = cli.get(f"/unlock/options?c={cid}")
    assert r.status_code == 200
    assert any(e["id"] == "AAAA" for e in r.json()["allowCredentials"])


def test_unlock_verify_com_csrf_errado_e_403(cli):
    cid = _cria_challenge_unlock(cli)
    cli.get(f"/unlock?c={cid}")  # emite o csrf real
    r = cli.post("/unlock/verify",
                 json={"challenge_id": cid, "assertion": {}, "csrf": "errado"})
    assert r.status_code == 403


def test_unlock_verify_completo_cria_sessao_e_entrega_handle_ao_gateway(cli, monkeypatch):
    monkeypatch.setattr(wsvc, "verificar_asserção", lambda *a, **k: "cred-1")
    cid = _cria_challenge_unlock(cli)
    csrf = _csrf_de(cli.get(f"/unlock?c={cid}").text)

    r = cli.post("/unlock/verify",
                 json={"challenge_id": cid, "assertion": {"id": "cred-1"},
                       "csrf": csrf})
    assert r.status_code == 200
    assert r.json() == {"ok": True}
    # o corpo da resposta NUNCA devolve o handle em claro
    assert "vh_" not in r.text

    # o gateway retira o handle pelo canal interno, protegido por gateway key
    resultado = cli.get(f"/internal/challenges/{cid}/result", headers=H).json()
    assert resultado["status"] == "confirmed"
    assert resultado["value"].startswith("vh_")

    # segunda tentativa de verify com o mesmo challenge falha -- single use
    r2 = cli.post("/unlock/verify",
                  json={"challenge_id": cid, "assertion": {"id": "cred-1"},
                        "csrf": csrf})
    assert r2.status_code in (403, 404)


def test_unlock_verify_com_webauthn_invalido_nao_cria_sessao(cli, monkeypatch):
    def falha(*a, **k):
        raise wsvc.ErroWebAuthn("assinatura invalida")
    monkeypatch.setattr(wsvc, "verificar_asserção", falha)
    cid = _cria_challenge_unlock(cli)
    csrf = _csrf_de(cli.get(f"/unlock?c={cid}").text)

    r = cli.post("/unlock/verify",
                 json={"challenge_id": cid, "assertion": {}, "csrf": csrf})
    assert r.status_code == 403

    conn = cli.app.state.conn
    assert conn.execute("SELECT COUNT(*) AS n FROM sessions").fetchone()["n"] == 0


# ---------------------------------------------------------------------------
# Extensao: fluxo completo de confirm (options + verify emite token)
# ---------------------------------------------------------------------------

def test_confirm_verify_completo_emite_token_de_confirmacao(cli, monkeypatch):
    monkeypatch.setattr(wsvc, "verificar_asserção", lambda *a, **k: "cred-1")
    args = {"id": "github"}
    cid = cli.post("/internal/challenges",
                   json={"kind": "confirm", "tool": "read_secret", "args": args},
                   headers=H).json()["challenge_id"]
    csrf = _csrf_de(cli.get(f"/confirm?c={cid}").text)

    r = cli.post("/confirm/verify",
                 json={"challenge_id": cid, "assertion": {"id": "cred-1"},
                       "csrf": csrf})
    assert r.status_code == 200

    resultado = cli.get(f"/internal/challenges/{cid}/result", headers=H).json()
    assert resultado["status"] == "confirmed"
    token = resultado["value"]
    assert token.startswith("ct_")

    # o token so vale para a tool e os args exatos que foram mostrados
    conn = cli.app.state.conn
    d = digest.calcular(DIGEST_KEY, "read_secret", args)
    assert confirmations.consumir(conn, token, "read_secret", d, 10**9) is True


def test_confirm_verify_sem_csrf_e_403(cli):
    cid = cli.post("/internal/challenges",
                   json={"kind": "confirm", "tool": "t", "args": {}},
                   headers=H).json()["challenge_id"]
    r = cli.post("/confirm/verify",
                 json={"challenge_id": cid, "assertion": {}})
    assert r.status_code == 403


# ---------------------------------------------------------------------------
# Extensao: registro de passkey via bootstrap token
# ---------------------------------------------------------------------------

def test_registro_com_token_errado_e_403(cli):
    assert cli.get("/register?t=errado").status_code == 403


def test_registro_completo_options_e_verify(cli, monkeypatch):
    token = cli.app.state.bootstrap
    pagina = cli.get(f"/register?t={token}")
    assert pagina.status_code == 200
    csrf = _csrf_de(pagina.text)

    opcoes = cli.get(f"/register/options?t={token}")
    assert opcoes.status_code == 200
    assert "challenge" in opcoes.json()

    monkeypatch.setattr(wsvc, "verificar_registro",
                        lambda *a, **k: "cred-novo")
    r = cli.post("/register/verify",
                 json={"token": token, "csrf": csrf,
                       "credential": {"id": "AAAA", "rawId": "x",
                                     "type": "public-key", "response": {}},
                       "nome": "yubikey"})
    assert r.status_code == 200
    assert r.json()["credential_id"] == "cred-novo"


def test_registro_verify_com_bootstrap_errado_e_403(cli):
    r = cli.post("/register/verify",
                 json={"token": "errado", "csrf": "y",
                       "credential": {"id": "A", "rawId": "x",
                                     "type": "public-key", "response": {}}})
    assert r.status_code == 403


# ---------------------------------------------------------------------------
# Extensao: /sessions e /sessions/revoke-all -- o dono gerencia as proprias
# sessoes a partir do navegador que fez o unlock, via cookie HttpOnly.
# ---------------------------------------------------------------------------

def test_sessions_sem_cookie_e_403(cli):
    assert cli.get("/sessions").status_code == 403


def test_sessions_revoke_all_sem_cookie_e_403(cli):
    r = cli.post("/sessions/revoke-all", json={"csrf": "y"})
    assert r.status_code == 403


# As quatro abaixo usam tempo REAL (nao a fixture `now`, fixa em 2025) porque
# _sessao_atual roda time.time() de verdade -- mesma razao do comentario em
# test_api_interna.py::test_verify_sessao_valida_grava_tool_allowed.

def test_sessions_com_cookie_valido_mostra_sessao(cli):
    import time as _time
    conn = cli.app.state.conn
    handle = sessions.criar(conn, "cred-1", "sub-1", int(_time.time()))
    r = cli.get("/sessions", cookies={"vault_handle": handle})
    assert r.status_code == 200
    d = r.json()
    assert d["credential_id"] == "cred-1"
    assert d["csrf"]


def test_sessions_revoke_all_com_cookie_e_csrf_revoga_tudo(cli):
    import time as _time
    conn = cli.app.state.conn
    handle = sessions.criar(conn, "cred-1", "sub-1", int(_time.time()))
    csrf = cli.get("/sessions", cookies={"vault_handle": handle}).json()["csrf"]

    r = cli.post("/sessions/revoke-all", json={"csrf": csrf},
                 cookies={"vault_handle": handle})
    assert r.status_code == 200
    assert r.json()["revoked"] == 1

    linha = conn.execute(
        "SELECT revoked_at FROM sessions").fetchone()
    assert linha["revoked_at"] is not None


def test_sessions_revoke_all_com_csrf_errado_e_403(cli):
    import time as _time
    conn = cli.app.state.conn
    handle = sessions.criar(conn, "cred-1", "sub-1", int(_time.time()))
    cli.get("/sessions", cookies={"vault_handle": handle})
    r = cli.post("/sessions/revoke-all", json={"csrf": "errado"},
                 cookies={"vault_handle": handle})
    assert r.status_code == 403


def test_sessions_revoke_all_exige_origem_correta(cli):
    import time as _time
    conn = cli.app.state.conn
    handle = sessions.criar(conn, "cred-1", "sub-1", int(_time.time()))
    csrf = cli.get("/sessions", cookies={"vault_handle": handle}).json()["csrf"]
    r = cli.post("/sessions/revoke-all", json={"csrf": csrf},
                 cookies={"vault_handle": handle},
                 headers={"Origin": "https://malicioso.example"})
    assert r.status_code == 403


# ---------------------------------------------------------------------------
# Regressao: rotas publicas tambem tocam a conexao sqlite compartilhada
# (_pendente, _opcoes_para, etc.) -- mesma classe de bug corrigida na Task 10
# (ver eb0ba1f). Bate nas rotas GET publicas de verdade, em paralelo, para
# garantir que nenhum caminho novo escapou do lock.
# ---------------------------------------------------------------------------

N_THREADS = 8
REQS_POR_THREAD = 15


def test_rotas_publicas_concorrentes_nao_corrompem_a_conexao_compartilhada(cli):
    cids = [cli.post("/internal/challenges", json={"kind": "unlock"},
                     headers=H).json()["challenge_id"]
            for _ in range(N_THREADS)]

    def bater(cid):
        respostas = []
        for _ in range(REQS_POR_THREAD):
            respostas.append(cli.get(f"/unlock?c={cid}"))
            respostas.append(cli.get(f"/unlock/options?c={cid}"))
        return respostas

    with ThreadPoolExecutor(max_workers=N_THREADS) as pool:
        futuros = [pool.submit(bater, cid) for cid in cids]
        resultados = [f.result() for f in futuros]  # propaga excecao, se houver

    todas = [r for grupo in resultados for r in grupo]
    assert len(todas) == N_THREADS * REQS_POR_THREAD * 2
    # /unlock sempre 200 (challenge segue pendente -- GET nao consome); sem
    # passkey registrada /unlock/options sempre 409. Nenhum 5xx em nenhum caso.
    for r in todas:
        assert r.status_code < 500
