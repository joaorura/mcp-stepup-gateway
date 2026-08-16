import time
from concurrent.futures import ThreadPoolExecutor

import pytest
from fastapi.testclient import TestClient

from src.authsvc.api import criar_app
from src.authsvc.config import AppConfig

CHAVE = "chave-do-compose"


@pytest.fixture
def cli(tmp_path):
    cfg = AppConfig(db=str(tmp_path / "t.db"), rp_id="auth.exemplo.net",
                    rp_name="Vault", origin="https://auth.exemplo.net",
                    gateway_key=CHAVE, digest_key=b"k" * 32,
                    purge_on_start=True)
    app = criar_app(cfg)
    with TestClient(app) as cli:
        yield cli


H = {"X-Gateway-Key": CHAVE}


def test_sem_chave_do_gateway_e_401(cli):
    r = cli.post("/internal/challenges", json={"kind": "unlock"})
    assert r.status_code == 401


def test_chave_errada_e_401(cli):
    r = cli.post("/internal/challenges", json={"kind": "unlock"},
                 headers={"X-Gateway-Key": "errada"})
    assert r.status_code == 401


def test_cria_challenge_de_unlock(cli):
    r = cli.post("/internal/challenges", json={"kind": "unlock"}, headers=H)
    assert r.status_code == 200
    d = r.json()
    assert d["expires_in"] == 120
    assert d["challenge_id"]
    assert d["url"].startswith("https://auth.exemplo.net/unlock?c=")


def test_cria_challenge_de_confirm_com_digest(cli):
    r = cli.post("/internal/challenges",
                 json={"kind": "confirm", "tool": "read_secret",
                       "args": {"id": "github"}}, headers=H)
    assert r.status_code == 200
    assert r.json()["expires_in"] == 90
    assert "/confirm?c=" in r.json()["url"]


def test_resultado_antes_de_confirmar_e_pending(cli):
    cid = cli.post("/internal/challenges", json={"kind": "unlock"},
                   headers=H).json()["challenge_id"]
    r = cli.get(f"/internal/challenges/{cid}/result", headers=H)
    assert r.json()["status"] == "pending"


def test_verify_de_handle_desconhecido(cli):
    r = cli.post("/internal/sessions/verify",
                 json={"handle": "vh_x", "tool": "t",
                       "oauth_subject": "sub"}, headers=H)
    assert r.json() == {"valid": False, "reason": "no_session",
                        "level": 0, "expires_in": 0}


def test_rota_interna_nao_vaza_detalhe_de_erro(cli):
    r = cli.post("/internal/challenges", json={"kind": "invalido"}, headers=H)
    assert r.status_code == 400
    assert "traceback" not in r.text.lower()


# --- auditoria: cada decisao das tres rotas internas grava uma linha ---

def _linhas_audit(cli):
    conn = cli.app.state.conn
    return conn.execute("SELECT * FROM audit_log").fetchall()


def test_criar_challenge_grava_audit_challenge_created(cli):
    cli.post("/internal/challenges", json={"kind": "unlock"}, headers=H)
    linhas = _linhas_audit(cli)
    assert len(linhas) == 1
    assert (linhas[0]["event"], linhas[0]["outcome"]) == ("CHALLENGE_CREATED", "ok")


def test_verify_sessao_valida_grava_tool_allowed(cli):
    # cria uma sessao valida direto no banco para exercitar o caminho valido=True
    # -- precisa ser "agora" real, porque a rota usa time.time(), nao um relogio
    # injetado (o handle so existiria depois de uma cerimonia webauthn real).
    import time as _time

    from src.authsvc import sessions
    conn = cli.app.state.conn
    handle = sessions.criar(conn, "cred-1", "sub-1", int(_time.time()))

    r = cli.post("/internal/sessions/verify",
                 json={"handle": handle, "tool": "obsidian_search",
                       "oauth_subject": "sub-1"}, headers=H)
    assert r.json()["valid"] is True

    linhas = _linhas_audit(cli)
    assert len(linhas) == 1
    assert (linhas[0]["event"], linhas[0]["outcome"]) == ("TOOL_ALLOWED", "ok")
    assert linhas[0]["tool_name"] == "obsidian_search"
    assert linhas[0]["level"] == 1


def test_verify_sessao_invalida_grava_tool_denied(cli):
    r = cli.post("/internal/sessions/verify",
                 json={"handle": "vh_x", "tool": "obsidian_search",
                       "oauth_subject": "sub"}, headers=H)
    assert r.json()["valid"] is False

    linhas = _linhas_audit(cli)
    assert len(linhas) == 1
    assert (linhas[0]["event"], linhas[0]["outcome"]) == ("TOOL_DENIED", "no_session")


def test_consumir_confirmacao_ok_grava_confirm_ok(cli):
    import time as _time

    from src.authsvc import confirmations, digest
    conn = cli.app.state.conn
    d = digest.calcular(b"k" * 32, "read_secret", {"id": "github"})
    token = confirmations.emitir(conn, "read_secret", d, int(_time.time()))

    r = cli.post("/internal/confirmations/consume",
                 json={"token": token, "tool": "read_secret",
                       "args": {"id": "github"}}, headers=H)
    assert r.json()["ok"] is True

    linhas = _linhas_audit(cli)
    assert len(linhas) == 1
    assert (linhas[0]["event"], linhas[0]["outcome"]) == ("CONFIRM_OK", "ok")
    assert linhas[0]["tool_name"] == "read_secret"


def test_consumir_confirmacao_invalida_grava_confirm_denied(cli):
    r = cli.post("/internal/confirmations/consume",
                 json={"token": "ct_inexistente", "tool": "read_secret",
                       "args": {"id": "github"}}, headers=H)
    assert r.json()["ok"] is False

    linhas = _linhas_audit(cli)
    assert len(linhas) == 1
    assert (linhas[0]["event"], linhas[0]["outcome"]) == ("CONFIRM_DENIED", "invalido")


# --- config: DIGEST_KEY curta falha no CONSTRUCT, nao no primeiro uso ---

def test_digest_key_curta_falha_na_construcao_do_config():
    with pytest.raises(ValueError, match="DIGEST_KEY"):
        AppConfig(db=":memory:", rp_id="r", rp_name="Vault", origin="https://x",
                 gateway_key="k", digest_key=b"k" * 16, purge_on_start=False)


def test_do_ambiente_propaga_erro_de_digest_key_curta(monkeypatch):
    monkeypatch.setenv("WEBAUTHN_RP_ID", "auth.exemplo.net")
    monkeypatch.setenv("PUBLIC_ORIGIN", "https://auth.exemplo.net")
    monkeypatch.setenv("GATEWAY_KEY", "k")
    monkeypatch.setenv("DIGEST_KEY", "aa" * 16)  # 16 bytes, curta demais
    with pytest.raises(ValueError, match="DIGEST_KEY"):
        AppConfig.do_ambiente()


# --- regressao: acesso concorrente a conexao sqlite compartilhada ---
#
# check_same_thread=False (store.py) so destrava o uso entre threads; sem um
# lock serializando o acesso a `conn`, o cache de prepared statements do
# modulo sqlite3 do Python nao e thread-safe e corrompe sob concorrencia real
# -- ver task-10-report.md. Este teste dispara requisicoes de verdade em
# paralelo (nao apenas chamadas diretas de funcao) para reproduzir o cenario
# em que o bug apareceu: multiplas threads de worker do FastAPI batendo na
# mesma Connection ao mesmo tempo.

N_THREADS = 8
REQS_POR_THREAD = 15


def test_verify_concorrente_nao_corrompe_a_conexao_compartilhada(cli):
    from src.authsvc import sessions

    conn = cli.app.state.conn
    handle = sessions.criar(conn, "cred-1", "sub-1", int(time.time()))

    def bater():
        respostas = []
        for _ in range(REQS_POR_THREAD):
            r = cli.post("/internal/sessions/verify",
                        json={"handle": handle, "tool": "obsidian_search",
                              "oauth_subject": "sub-1"}, headers=H)
            respostas.append(r)
        return respostas

    with ThreadPoolExecutor(max_workers=N_THREADS) as pool:
        futuros = [pool.submit(bater) for _ in range(N_THREADS)]
        resultados = [f.result() for f in futuros]  # propaga excecao, se houver

    todas = [r for grupo in resultados for r in grupo]
    assert len(todas) == N_THREADS * REQS_POR_THREAD
    for r in todas:
        assert r.status_code == 200
        assert r.json()["valid"] is True

    # cada requisicao bem-sucedida grava exatamente uma linha de auditoria --
    # se o lock vazasse uma corrida, o total divergiria da contagem esperada.
    total_audit = conn.execute(
        "SELECT COUNT(*) AS n FROM audit_log WHERE event='TOOL_ALLOWED'"
    ).fetchone()["n"]
    assert total_audit == N_THREADS * REQS_POR_THREAD


def test_challenges_concorrentes_nao_corrompem_a_conexao_compartilhada(cli):
    def bater():
        respostas = []
        for _ in range(REQS_POR_THREAD):
            r = cli.post("/internal/challenges", json={"kind": "unlock"},
                        headers=H)
            respostas.append(r)
        return respostas

    with ThreadPoolExecutor(max_workers=N_THREADS) as pool:
        futuros = [pool.submit(bater) for _ in range(N_THREADS)]
        resultados = [f.result() for f in futuros]

    todas = [r for grupo in resultados for r in grupo]
    assert len(todas) == N_THREADS * REQS_POR_THREAD
    ids = set()
    for r in todas:
        assert r.status_code == 200
        ids.add(r.json()["challenge_id"])
    # todo challenge_id e unico -- nenhuma corrida fez duas respostas
    # colidirem ou uma escrita pisar na outra.
    assert len(ids) == N_THREADS * REQS_POR_THREAD
