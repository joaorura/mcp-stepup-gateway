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


def test_abrir_adiciona_args_json_a_um_banco_pre_existente_sem_a_coluna(tmp_path):
    """CREATE TABLE IF NOT EXISTS e um no-op se a tabela ja existe -- um
    banco criado antes de args_json existir (Tasks 5-12, ou um deploy real
    que ja rodou as migracoes uma vez) precisa do ALTER explicito em
    store.abrir(). Sem ele, o primeiro challenges.criar(..., args_json=...)
    falharia com "no column named args_json" (Finding I4 do review da
    Task 13)."""
    caminho = str(tmp_path / "legado.db")
    # Recria o schema ANTIGO na mao, sem a coluna args_json -- simula um
    # banco que rodou store.abrir() antes desta task existir.
    bruto = sqlite3.connect(caminho)
    bruto.execute(
        """CREATE TABLE challenges (
            challenge_id       TEXT PRIMARY KEY,
            kind               TEXT NOT NULL CHECK (kind IN ('unlock','confirm')),
            webauthn_challenge BLOB NOT NULL,
            tool_name          TEXT,
            args_digest        BLOB,
            mcp_session_id     TEXT,
            oauth_subject      TEXT,
            created_at         INTEGER NOT NULL,
            expires_at         INTEGER NOT NULL,
            used_at            INTEGER,
            result_taken_at    INTEGER,
            payload            BLOB
        )""")
    bruto.commit()
    bruto.close()

    colunas_antes = {r[1] for r in sqlite3.connect(caminho).execute(
        "PRAGMA table_info(challenges)")}
    assert "args_json" not in colunas_antes  # confirma o cenario "legado"

    conn = store.abrir(caminho)  # nao pode levantar
    colunas_depois = {r[1] for r in conn.execute("PRAGMA table_info(challenges)")}
    assert "args_json" in colunas_depois

    # a coluna nova precisa aceitar escrita de verdade, nao so existir
    conn.execute(
        "INSERT INTO challenges (challenge_id, kind, webauthn_challenge,"
        " args_json, created_at, expires_at)"
        " VALUES ('x','confirm',X'00','{}',1,2)")
    assert conn.execute(
        "SELECT args_json FROM challenges WHERE challenge_id='x'"
    ).fetchone()[0] == "{}"


def test_abrir_em_banco_novo_ja_nasce_com_args_json(tmp_path):
    """Sem banco legado nenhum de por meio -- so confirma que o caminho novo
    (CREATE TABLE direto) e o caminho de ALTER nao conflitam."""
    conn = store.abrir(str(tmp_path / "novo.db"))
    colunas = {r[1] for r in conn.execute("PRAGMA table_info(challenges)")}
    assert "args_json" in colunas
