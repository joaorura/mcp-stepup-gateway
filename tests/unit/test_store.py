import sqlite3
from src.authsvc import store


def test_abrir_cria_todas_as_tabelas(tmp_path):
    conn = store.abrir(str(tmp_path / "t.db"))
    nomes = {r[0] for r in conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table'")}
    assert {"credentials", "challenges", "sessions",
            "confirmations", "audit_log"} <= nomes


def test_abrir_liga_wal(tmp_path):
    conn = store.abrir(str(tmp_path / "t.db"))
    assert conn.execute("PRAGMA journal_mode").fetchone()[0].lower() == "wal"


def test_abrir_e_idempotente(tmp_path):
    caminho = str(tmp_path / "t.db")
    store.abrir(caminho).close()
    store.abrir(caminho).close()  # nao pode levantar


def test_kind_de_challenge_e_restrito(tmp_path):
    conn = store.abrir(str(tmp_path / "t.db"))
    try:
        conn.execute(
            "INSERT INTO challenges (challenge_id, kind, webauthn_challenge,"
            " created_at, expires_at) VALUES ('x','invalido',X'00',1,2)")
        raise AssertionError("deveria ter recusado kind invalido")
    except sqlite3.IntegrityError:
        pass
