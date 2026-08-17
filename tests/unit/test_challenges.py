import threading

import pytest

from src.authsvc import challenges, store


@pytest.fixture
def conn(tmp_path):
    return store.abrir(str(tmp_path / "t.db"))


def test_purgar_expiradas_apaga_payload_nao_retirado(conn, now):
    cid, _ = challenges.criar(conn, "unlock", now)
    challenges.consumir(conn, cid, now)
    challenges.guardar_resultado(conn, cid, b"vh_segredo", now)
    challenges.purgar_expiradas(conn, now + 121)  # depois do TTL de unlock
    linha = conn.execute(
        "SELECT payload FROM challenges WHERE challenge_id=?", (cid,)
    ).fetchone()
    assert linha["payload"] is None


def test_purgar_expiradas_nao_mexe_em_payload_ainda_valido(conn, now):
    cid, _ = challenges.criar(conn, "unlock", now)
    challenges.consumir(conn, cid, now)
    challenges.guardar_resultado(conn, cid, b"vh_segredo", now)
    challenges.purgar_expiradas(conn, now + 10)  # ainda dentro do TTL
    assert challenges.retirar_resultado(conn, cid, now + 10) == b"vh_segredo"


def test_criar_devolve_id_e_challenge_de_32_bytes(conn, now):
    cid, ch = challenges.criar(conn, "unlock", now)
    assert len(cid) >= 22
    assert len(ch) == 32


def test_dois_challenges_nunca_colidem(conn, now):
    vistos = {challenges.criar(conn, "unlock", now) for _ in range(200)}
    assert len(vistos) == 200


def test_ttl_por_tipo(conn, now):
    cid_u, _ = challenges.criar(conn, "unlock", now)
    cid_c, _ = challenges.criar(conn, "confirm", now)
    exp = dict(conn.execute(
        "SELECT challenge_id, expires_at FROM challenges").fetchall())
    assert exp[cid_u] == now + 120
    assert exp[cid_c] == now + 90


def test_consumir_funciona_uma_vez(conn, now):
    cid, _ = challenges.criar(conn, "unlock", now)
    assert challenges.consumir(conn, cid, now) is not None


def test_consumir_duas_vezes_falha(conn, now):
    """Replay de challenge -- teste da §20 da spec."""
    cid, _ = challenges.criar(conn, "unlock", now)
    challenges.consumir(conn, cid, now)
    assert challenges.consumir(conn, cid, now) is None


def test_consumir_expirado_falha(conn, now):
    cid, _ = challenges.criar(conn, "unlock", now)
    assert challenges.consumir(conn, cid, now + 121) is None


def test_consumir_na_borda_exata_ainda_vale(conn, now):
    cid, _ = challenges.criar(conn, "unlock", now)
    assert challenges.consumir(conn, cid, now + 120) is not None


def test_consumir_inexistente_devolve_none(conn, now):
    assert challenges.consumir(conn, "nao_existe", now) is None


def test_resultado_e_single_use(conn, now):
    cid, _ = challenges.criar(conn, "unlock", now)
    challenges.consumir(conn, cid, now)
    challenges.guardar_resultado(conn, cid, b"vh_segredo", now)
    assert challenges.retirar_resultado(conn, cid, now) == b"vh_segredo"
    assert challenges.retirar_resultado(conn, cid, now) is None


def test_resultado_nao_sai_antes_de_confirmar(conn, now):
    cid, _ = challenges.criar(conn, "unlock", now)
    assert challenges.retirar_resultado(conn, cid, now) is None


def test_confirm_guarda_tool_e_digest(conn, now):
    cid, _ = challenges.criar(conn, "confirm", now,
                              tool="read_secret", args_digest=b"d" * 32)
    linha = challenges.consumir(conn, cid, now)
    assert linha["tool_name"] == "read_secret"
    assert linha["args_digest"] == b"d" * 32


def test_consumo_concorrente_so_um_vence(tmp_path, now):
    """Single-use tem de valer sob corrida real, nao so em chamadas em serie.

    Cada thread abre a SUA conexao (sqlite3 nao compartilha conexao entre
    threads) e todas correm contra o mesmo challenge.
    """
    caminho = str(tmp_path / "corrida.db")
    principal = store.abrir(caminho)
    cid, _ = challenges.criar(principal, "unlock", now)

    largada = threading.Barrier(8)
    vencedores: list[object] = []
    trava = threading.Lock()

    def tentar():
        c = store.abrir(caminho)
        largada.wait()
        linha = challenges.consumir(c, cid, now)
        with trava:
            vencedores.append(linha)
        c.close()

    fios = [threading.Thread(target=tentar) for _ in range(8)]
    for f in fios:
        f.start()
    for f in fios:
        f.join()

    assert sum(1 for v in vencedores if v is not None) == 1


def test_retirada_de_resultado_concorrente_so_um_vence(tmp_path, now):
    """O payload nao pode sair duas vezes nem sob corrida."""
    caminho = str(tmp_path / "corrida2.db")
    principal = store.abrir(caminho)
    cid, _ = challenges.criar(principal, "unlock", now)
    challenges.consumir(principal, cid, now)
    challenges.guardar_resultado(principal, cid, b"vh_segredo", now)

    largada = threading.Barrier(8)
    saidas: list[bytes | None] = []
    trava = threading.Lock()

    def tentar():
        c = store.abrir(caminho)
        largada.wait()
        p = challenges.retirar_resultado(c, cid, now)
        with trava:
            saidas.append(p)
        c.close()

    fios = [threading.Thread(target=tentar) for _ in range(8)]
    for f in fios:
        f.start()
    for f in fios:
        f.join()

    assert [s for s in saidas if s is not None] == [b"vh_segredo"]
