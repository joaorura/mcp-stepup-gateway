import re
import time as _time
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
# Sec-Fetch-Site: navegadores mandam isto automaticamente em toda chamada
# fetch()/XHR same-origin; nos testes precisa ser simulado na mao para os
# caminhos que esperam passar pelas checagens de seguranca e chegar na
# logica de verdade da rota.
SFS = {"Sec-Fetch-Site": "same-origin"}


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


def _cria_challenge_confirm(cli, tool="t", args=None) -> str:
    return cli.post("/internal/challenges",
                    json={"kind": "confirm", "tool": tool, "args": args or {}},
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
                 json={"challenge_id": cid, "assertion": {}, "csrf": "errado"},
                 headers=SFS)
    assert r.status_code == 403


def test_unlock_verify_sem_sec_fetch_site_e_403(cli):
    """Requisicao sem o header que so um navegador de verdade manda -- mesmo
    com Origin e csrf corretos, tem de cair."""
    cid = _cria_challenge_unlock(cli)
    csrf = _csrf_de(cli.get(f"/unlock?c={cid}").text)
    r = cli.post("/unlock/verify",
                 json={"challenge_id": cid, "assertion": {}, "csrf": csrf})
    assert r.status_code == 403


def test_unlock_verify_com_sec_fetch_site_cross_site_e_403(cli):
    cid = _cria_challenge_unlock(cli)
    csrf = _csrf_de(cli.get(f"/unlock?c={cid}").text)
    r = cli.post("/unlock/verify",
                 json={"challenge_id": cid, "assertion": {}, "csrf": csrf},
                 headers={"Sec-Fetch-Site": "cross-site"})
    assert r.status_code == 403


def test_unlock_verify_completo_cria_sessao_e_entrega_handle_ao_gateway(cli, monkeypatch):
    monkeypatch.setattr(wsvc, "verificar_asserção", lambda *a, **k: "cred-1")
    cid = _cria_challenge_unlock(cli)
    csrf = _csrf_de(cli.get(f"/unlock?c={cid}").text)

    r = cli.post("/unlock/verify",
                 json={"challenge_id": cid, "assertion": {"id": "cred-1"},
                       "csrf": csrf}, headers=SFS)
    assert r.status_code == 200
    assert r.json() == {"ok": True}
    # o corpo da resposta NUNCA devolve o handle em claro, e nao ha cookie
    assert "vh_" not in r.text
    assert "vault_handle" not in r.headers.get("set-cookie", "")

    # o gateway retira o handle pelo canal interno, protegido por gateway key
    resultado = cli.get(f"/internal/challenges/{cid}/result", headers=H).json()
    assert resultado["status"] == "confirmed"
    assert resultado["value"].startswith("vh_")

    # segunda tentativa de verify com o mesmo challenge falha -- single use
    r2 = cli.post("/unlock/verify",
                  json={"challenge_id": cid, "assertion": {"id": "cred-1"},
                        "csrf": csrf}, headers=SFS)
    assert r2.status_code in (403, 404)


def test_unlock_verify_com_webauthn_invalido_nao_cria_sessao(cli, monkeypatch):
    def falha(*a, **k):
        raise wsvc.ErroWebAuthn("assinatura invalida")
    monkeypatch.setattr(wsvc, "verificar_asserção", falha)
    cid = _cria_challenge_unlock(cli)
    csrf = _csrf_de(cli.get(f"/unlock?c={cid}").text)

    r = cli.post("/unlock/verify",
                 json={"challenge_id": cid, "assertion": {}, "csrf": csrf},
                 headers=SFS)
    assert r.status_code == 403

    conn = cli.app.state.conn
    assert conn.execute("SELECT COUNT(*) AS n FROM sessions").fetchone()["n"] == 0


# ---------------------------------------------------------------------------
# Finding C1 (review da Task 13): nenhuma rota validava `kind`, entao um
# challenge de unlock e um de confirm eram intercambiaveis -- ver
# task-13-report.md para os dois cenarios que o review provou por execucao.
# ---------------------------------------------------------------------------

def test_unlock_pagina_rejeita_challenge_de_confirm(cli):
    cid = _cria_challenge_confirm(cli)
    assert cli.get(f"/unlock?c={cid}").status_code == 404


def test_confirm_pagina_rejeita_challenge_de_unlock(cli):
    cid = _cria_challenge_unlock(cli)
    assert cli.get(f"/confirm?c={cid}").status_code == 404


def test_unlock_options_rejeita_challenge_de_confirm(cli):
    _registra_credencial(cli)
    cid = _cria_challenge_confirm(cli)
    assert cli.get(f"/unlock/options?c={cid}").status_code == 404


def test_confirm_options_rejeita_challenge_de_unlock(cli):
    _registra_credencial(cli)
    cid = _cria_challenge_unlock(cli)
    assert cli.get(f"/confirm/options?c={cid}").status_code == 404


def test_unlock_verify_rejeita_challenge_de_confirm(cli, monkeypatch):
    """Sem a checagem de kind, aprovar isto mintava uma sessao L1 de leitura
    a partir de um challenge que deveria ter exigido L2 (confirm)."""
    monkeypatch.setattr(wsvc, "verificar_asserção", lambda *a, **k: "cred-1")
    cid = _cria_challenge_confirm(cli, tool="delete_everything")
    # /confirm seeda o csrf sob o mesmo challenge_id -- usa a rota certa para
    # nao confundir "csrf ausente" com o bug que este teste cobre.
    csrf = _csrf_de(cli.get(f"/confirm?c={cid}").text)

    r = cli.post("/unlock/verify",
                 json={"challenge_id": cid, "assertion": {"id": "cred-1"},
                       "csrf": csrf}, headers=SFS)
    assert r.status_code == 404

    conn = cli.app.state.conn
    assert conn.execute("SELECT COUNT(*) AS n FROM sessions").fetchone()["n"] == 0


def test_confirm_verify_rejeita_challenge_de_unlock(cli, monkeypatch):
    """Sem a checagem de kind, aprovar isto batia em bytes(None) porque
    challenges de unlock nao tem args_digest -- 500, e o challenge de unlock
    legitimo ja tinha sido consumido (autocommit) antes do crash, sem
    auditoria nenhuma."""
    monkeypatch.setattr(wsvc, "verificar_asserção", lambda *a, **k: "cred-1")
    cid = _cria_challenge_unlock(cli)
    csrf = _csrf_de(cli.get(f"/unlock?c={cid}").text)

    r = cli.post("/confirm/verify",
                 json={"challenge_id": cid, "assertion": {"id": "cred-1"},
                       "csrf": csrf}, headers=SFS)
    assert r.status_code == 404

    conn = cli.app.state.conn
    assert conn.execute(
        "SELECT COUNT(*) AS n FROM confirmations").fetchone()["n"] == 0
    # o challenge de unlock legitimo continua pendente -- nao foi queimado
    # por um verify que tentou usa-lo como se fosse de confirm.
    linha = conn.execute(
        "SELECT used_at FROM challenges WHERE challenge_id=?", (cid,)).fetchone()
    assert linha["used_at"] is None


# ---------------------------------------------------------------------------
# Extensao: fluxo completo de confirm (options + verify emite token)
# ---------------------------------------------------------------------------

def test_confirm_verify_completo_emite_token_de_confirmacao(cli, monkeypatch):
    monkeypatch.setattr(wsvc, "verificar_asserção", lambda *a, **k: "cred-1")
    args = {"id": "github"}
    cid = _cria_challenge_confirm(cli, tool="read_secret", args=args)
    csrf = _csrf_de(cli.get(f"/confirm?c={cid}").text)

    r = cli.post("/confirm/verify",
                 json={"challenge_id": cid, "assertion": {"id": "cred-1"},
                       "csrf": csrf}, headers=SFS)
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
    cid = _cria_challenge_confirm(cli)
    r = cli.post("/confirm/verify",
                 json={"challenge_id": cid, "assertion": {}}, headers=SFS)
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
                       "nome": "yubikey"}, headers=SFS)
    assert r.status_code == 200
    assert r.json()["credential_id"] == "cred-novo"


def test_registro_verify_com_bootstrap_errado_e_403(cli):
    r = cli.post("/register/verify",
                 json={"token": "errado", "csrf": "y",
                       "credential": {"id": "A", "rawId": "x",
                                     "type": "public-key", "response": {}}},
                 headers=SFS)
    assert r.status_code == 403


def test_registro_verify_sem_sec_fetch_site_e_403(cli):
    token = cli.app.state.bootstrap
    csrf = _csrf_de(cli.get(f"/register?t={token}").text)
    r = cli.post("/register/verify",
                 json={"token": token, "csrf": csrf,
                       "credential": {"id": "A", "rawId": "x",
                                     "type": "public-key", "response": {}}})
    assert r.status_code == 403


# ---------------------------------------------------------------------------
# Finding C2 (review da Task 13): GET /sessions e o antigo /sessions/revoke-all
# baseado em cookie foram REMOVIDOS -- possuir o handle (que a propria LLM
# recebe legitimamente, spec §9/A6) nunca pode provar identidade do dono.
# revoke-all agora exige uma cerimonia WebAuthn fresca de verdade, igual ao
# unlock, reusando kind="unlock" (sem mudar o CHECK de challenges).
# ---------------------------------------------------------------------------

def test_get_sessions_nao_existe_mais(cli):
    """A rota antiga, autenticada so por posse de cookie, foi removida."""
    assert cli.get("/sessions").status_code == 404


def test_revoke_all_pagina_cria_challenge_de_unlock(cli):
    r = cli.get("/sessions/revoke-all")
    assert r.status_code == 200
    m = re.search(r'data-challenge="([^"]+)"', r.text)
    assert m
    conn = cli.app.state.conn
    linha = conn.execute("SELECT kind FROM challenges WHERE challenge_id=?",
                         (m.group(1),)).fetchone()
    assert linha["kind"] == "unlock"


def test_revoke_all_options_sem_passkey_registrada_e_409(cli):
    pagina = cli.get("/sessions/revoke-all").text
    cid = re.search(r'data-challenge="([^"]+)"', pagina).group(1)
    assert cli.get(f"/sessions/revoke-all/options?c={cid}").status_code == 409


def test_revoke_all_verify_sem_csrf_e_403(cli):
    pagina = cli.get("/sessions/revoke-all").text
    cid = re.search(r'data-challenge="([^"]+)"', pagina).group(1)
    r = cli.post("/sessions/revoke-all/verify",
                 json={"challenge_id": cid, "assertion": {}}, headers=SFS)
    assert r.status_code == 403


def test_revoke_all_verify_sem_sec_fetch_site_e_403(cli):
    pagina = cli.get("/sessions/revoke-all").text
    cid = re.search(r'data-challenge="([^"]+)"', pagina).group(1)
    csrf = _csrf_de(pagina)
    r = cli.post("/sessions/revoke-all/verify",
                 json={"challenge_id": cid, "assertion": {}, "csrf": csrf})
    assert r.status_code == 403


def test_revoke_all_verify_com_bare_handle_nao_revoga_nada(cli):
    """O ataque que o Finding C2 provou: so ter o handle (sem NENHUM toque
    de passkey) nao pode mais derrubar as sessoes de todo mundo. Sem uma
    cerimonia WebAuthn valida, nem um challenge_id/csrf real emitido pela
    pagina passam pela verificacao -- so apresentar o handle como cookie ou
    no corpo simplesmente nao e mais aceito em lugar nenhum."""
    conn = cli.app.state.conn
    sessions.criar(conn, "cred-1", "sub-1", int(_time.time()))
    r = cli.post("/sessions/revoke-all/verify",
                 json={"challenge_id": "vh_qualquer_coisa", "assertion": {},
                       "csrf": "y"}, headers=SFS)
    assert r.status_code in (403, 404)
    assert conn.execute(
        "SELECT COUNT(*) AS n FROM sessions WHERE revoked_at IS NOT NULL"
    ).fetchone()["n"] == 0


def test_revoke_all_verify_com_webauthn_invalido_nao_revoga(cli, monkeypatch):
    def falha(*a, **k):
        raise wsvc.ErroWebAuthn("assinatura invalida")
    monkeypatch.setattr(wsvc, "verificar_asserção", falha)

    conn = cli.app.state.conn
    sessions.criar(conn, "cred-1", "sub-1", int(_time.time()))

    pagina = cli.get("/sessions/revoke-all").text
    cid = re.search(r'data-challenge="([^"]+)"', pagina).group(1)
    csrf = _csrf_de(pagina)

    r = cli.post("/sessions/revoke-all/verify",
                 json={"challenge_id": cid, "assertion": {}, "csrf": csrf},
                 headers=SFS)
    assert r.status_code == 403
    assert conn.execute(
        "SELECT COUNT(*) AS n FROM sessions WHERE revoked_at IS NOT NULL"
    ).fetchone()["n"] == 0


def test_revoke_all_completo_com_passkey_revoga_tudo(cli, monkeypatch):
    monkeypatch.setattr(wsvc, "verificar_asserção", lambda *a, **k: "cred-1")

    conn = cli.app.state.conn
    sessions.criar(conn, "cred-1", "sub-1", int(_time.time()))
    sessions.criar(conn, "cred-1", "sub-2", int(_time.time()))

    pagina = cli.get("/sessions/revoke-all").text
    cid = re.search(r'data-challenge="([^"]+)"', pagina).group(1)
    csrf = _csrf_de(pagina)

    r = cli.post("/sessions/revoke-all/verify",
                 json={"challenge_id": cid, "assertion": {"id": "cred-1"},
                       "csrf": csrf}, headers=SFS)
    assert r.status_code == 200
    assert r.json()["revoked"] == 2

    conn = cli.app.state.conn
    n_ativas = conn.execute(
        "SELECT COUNT(*) AS n FROM sessions WHERE revoked_at IS NULL"
    ).fetchone()["n"]
    assert n_ativas == 0

    # single-use: repetir com o mesmo challenge falha
    r2 = cli.post("/sessions/revoke-all/verify",
                  json={"challenge_id": cid, "assertion": {"id": "cred-1"},
                        "csrf": csrf}, headers=SFS)
    assert r2.status_code in (403, 404)


def test_revoke_all_verify_rejeita_challenge_de_confirm(cli, monkeypatch):
    """Mesma checagem de kind (Finding C1) tambem vale aqui: revoke-all
    reusa kind='unlock' de proposito, entao um challenge de confirm jamais
    pode ser aceito nesta rota."""
    monkeypatch.setattr(wsvc, "verificar_asserção", lambda *a, **k: "cred-1")
    cid = _cria_challenge_confirm(cli)
    csrf = _csrf_de(cli.get(f"/confirm?c={cid}").text)
    r = cli.post("/sessions/revoke-all/verify",
                 json={"challenge_id": cid, "assertion": {"id": "cred-1"},
                       "csrf": csrf}, headers=SFS)
    assert r.status_code == 404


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
