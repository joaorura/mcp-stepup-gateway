import pytest
from src.authsvc import confirmations as cf, store

D1 = b"\x01" * 32
D2 = b"\x02" * 32


@pytest.fixture
def conn(tmp_path):
    return store.abrir(str(tmp_path / "t.db"))


def test_emitir_devolve_token_com_prefixo(conn, now):
    assert cf.emitir(conn, "read_secret", D1, now).startswith("ct_")


def test_consumir_com_digest_correto(conn, now):
    t = cf.emitir(conn, "read_secret", D1, now)
    assert cf.consumir(conn, t, "read_secret", D1, now) is True


def test_ARGS_SWAP_e_rejeitado(conn, now):
    """O teste mais importante do projeto: confirmar uma operacao e executar
    outra com os mesmos creditos. §20 da spec."""
    t = cf.emitir(conn, "read_note", D1, now)
    assert cf.consumir(conn, t, "read_note", D2, now) is False


def test_tool_swap_e_rejeitado(conn, now):
    t = cf.emitir(conn, "read_note", D1, now)
    assert cf.consumir(conn, t, "read_secret", D1, now) is False


def test_replay_e_rejeitado(conn, now):
    t = cf.emitir(conn, "read_secret", D1, now)
    assert cf.consumir(conn, t, "read_secret", D1, now) is True
    assert cf.consumir(conn, t, "read_secret", D1, now) is False


def test_expirado_e_rejeitado(conn, now):
    t = cf.emitir(conn, "read_secret", D1, now)
    assert cf.consumir(conn, t, "read_secret", D1, now + 61) is False


def test_borda_exata_ainda_vale(conn, now):
    t = cf.emitir(conn, "read_secret", D1, now)
    assert cf.consumir(conn, t, "read_secret", D1, now + 60) is True


def test_token_inexistente_e_rejeitado(conn, now):
    assert cf.consumir(conn, "ct_inventado", "read_secret", D1, now) is False


def test_token_em_claro_nao_e_persistido(conn, now):
    t = cf.emitir(conn, "read_secret", D1, now)
    linha = conn.execute("SELECT token_sha256 FROM confirmations").fetchone()
    assert t.encode() not in bytes(linha["token_sha256"])


def test_digest_errado_nao_queima_o_token(conn, now):
    """Uma tentativa com digest errado nao pode invalidar a confirmacao
    legitima -- senao vira DoS trivial contra o dono."""
    t = cf.emitir(conn, "read_secret", D1, now)
    assert cf.consumir(conn, t, "read_secret", D2, now) is False
    assert cf.consumir(conn, t, "read_secret", D1, now) is True
