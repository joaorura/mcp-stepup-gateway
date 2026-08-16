import threading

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


def test_consumo_concorrente_so_um_vence(tmp_path, now):
    """A garantia central do modulo: UMA execucao por token, sob corrida real.

    Os testes acima sao todos sequenciais e continuariam passando se o
    `AND consumed_at IS NULL` sumisse do WHERE do UPDATE -- a dupla execucao
    so aparece quando varias tentativas leem a linha antes de qualquer uma
    gravar. E exatamente essa janela que este teste abre de proposito.

    Cada thread abre a SUA conexao (sqlite3 nao compartilha conexao entre
    threads) e a barreira segura todas ate a ultima chegar, para que a
    largada seja de fato simultanea.
    """
    caminho = str(tmp_path / "corrida.db")
    principal = store.abrir(caminho)
    token = cf.emitir(principal, "read_secret", D1, now)

    largada = threading.Barrier(12)
    resultados: list[object] = []
    trava = threading.Lock()

    def tentar():
        c = store.abrir(caminho)
        largada.wait()
        try:
            r = cf.consumir(c, token, "read_secret", D1, now)
        except Exception as e:  # noqa: BLE001 -- contencao nao pode virar erro
            r = e
        with trava:
            resultados.append(r)
        c.close()

    fios = [threading.Thread(target=tentar) for _ in range(12)]
    for f in fios:
        f.start()
    for f in fios:
        f.join()

    assert [r for r in resultados if not isinstance(r, bool)] == []
    assert resultados.count(True) == 1
    assert resultados.count(False) == 11
