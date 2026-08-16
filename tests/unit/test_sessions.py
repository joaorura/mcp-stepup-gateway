# tests/unit/test_sessions.py
import pytest
from src.authsvc import sessions, store


@pytest.fixture
def conn(tmp_path):
    return store.abrir(str(tmp_path / "t.db"))


@pytest.fixture
def h(conn, now):
    return sessions.criar(conn, "cred1", "google-sub-1", now)


def test_handle_tem_prefixo_e_entropia(h):
    assert h.startswith("vh_")
    assert len(h) > 30


def test_handle_em_claro_nunca_e_persistido(conn, h):
    linha = conn.execute("SELECT handle_sha256 FROM sessions").fetchone()
    assert h.encode() not in bytes(linha["handle_sha256"])


def test_handle_valido_passa(conn, h, now):
    assert sessions.verificar(conn, h, "google-sub-1", now).valido is True


def test_handle_desconhecido_falha(conn, now):
    v = sessions.verificar(conn, "vh_inventado", "google-sub-1", now)
    assert (v.valido, v.motivo) == (False, "no_session")


def test_expiracao_absoluta(conn, h, now):
    v = sessions.verificar(conn, h, "google-sub-1", now + 901)
    assert (v.valido, v.motivo) == (False, "expired")


def test_idle_timeout(conn, h, now):
    v = sessions.verificar(conn, h, "google-sub-1", now + 301)
    assert (v.valido, v.motivo) == (False, "idle_timeout")


def test_uso_renova_o_idle_mas_nao_o_absoluto(conn, h, now):
    for t in (now + 200, now + 450, now + 700):
        assert sessions.verificar(conn, h, "google-sub-1", t).valido is True
    assert sessions.verificar(conn, h, "google-sub-1", now + 901).valido is False


def test_identidade_oauth_diferente_falha(conn, h, now):
    v = sessions.verificar(conn, h, "google-sub-OUTRO", now)
    assert (v.valido, v.motivo) == (False, "identity_mismatch")


def test_binding_de_transporte_quando_presente(conn, now):
    h = sessions.criar(conn, "c", "sub", now, mcp_session_id="S1")
    assert sessions.verificar(conn, h, "sub", now, mcp_session_id="S1").valido
    v = sessions.verificar(conn, h, "sub", now, mcp_session_id="S2")
    assert (v.valido, v.motivo) == (False, "transport_mismatch")


def test_sessao_sem_binding_aceita_qualquer_transporte(conn, h, now):
    """Quando o cliente nao envia Mcp-Session-Id, o handle sozinho carrega
    o escopo de conversa (ver decisao da Task 1)."""
    assert sessions.verificar(conn, h, "google-sub-1", now,
                              mcp_session_id="qualquer").valido is True


def test_revogar_todas(conn, h, now):
    assert sessions.revogar_todas(conn, now) == 1
    v = sessions.verificar(conn, h, "google-sub-1", now)
    assert (v.valido, v.motivo) == (False, "revoked")


def test_expira_em_decresce(conn, h, now):
    assert sessions.verificar(conn, h, "google-sub-1", now).expira_em == 900
    assert sessions.verificar(conn, h, "google-sub-1", now + 100).expira_em == 800


def test_purgar_remove_expiradas(conn, h, now):
    conn.execute("UPDATE sessions SET absolute_expires_at=?", (now - 1,))
    assert sessions.purgar(conn) == 1
