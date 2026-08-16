"""Persistencia SQLite do auth-service.

Este modulo nao tem regra de negocio -- so abre a conexao, aplica o schema
e devolve. Quem decide o que e sessao valida e src/authsvc/sessions.py.

WAL e ligado porque a API tem leitores concorrentes (verify de sessao em
toda tool call) e um escritor; sem WAL, um SELECT bloqueia o INSERT do
audit log e a latencia da tool call vira refem do log.
"""
import sqlite3

MIGRACOES: list[str] = [
    """CREATE TABLE IF NOT EXISTS credentials (
        credential_id TEXT PRIMARY KEY,
        public_key    BLOB NOT NULL,
        sign_count    INTEGER NOT NULL DEFAULT 0,
        aaguid        TEXT,
        name          TEXT,
        created_at    INTEGER NOT NULL,
        last_used_at  INTEGER
    )""",
    """CREATE TABLE IF NOT EXISTS challenges (
        challenge_id       TEXT PRIMARY KEY,
        kind               TEXT NOT NULL CHECK (kind IN ('unlock','confirm')),
        webauthn_challenge BLOB NOT NULL,
        tool_name          TEXT,
        args_digest        BLOB,
        args_json          TEXT,
        mcp_session_id     TEXT,
        oauth_subject      TEXT,
        created_at         INTEGER NOT NULL,
        expires_at         INTEGER NOT NULL,
        used_at            INTEGER,
        result_taken_at    INTEGER,
        payload            BLOB
    )""",
    """CREATE TABLE IF NOT EXISTS sessions (
        handle_sha256       BLOB PRIMARY KEY,
        credential_id       TEXT NOT NULL,
        oauth_subject       TEXT NOT NULL,
        mcp_session_id      TEXT,
        created_at          INTEGER NOT NULL,
        absolute_expires_at INTEGER NOT NULL,
        idle_expires_at     INTEGER NOT NULL,
        revoked_at          INTEGER
    )""",
    """CREATE TABLE IF NOT EXISTS confirmations (
        token_sha256 BLOB PRIMARY KEY,
        args_digest  BLOB NOT NULL,
        tool_name    TEXT NOT NULL,
        expires_at   INTEGER NOT NULL,
        consumed_at  INTEGER
    )""",
    """CREATE TABLE IF NOT EXISTS audit_log (
        id              INTEGER PRIMARY KEY AUTOINCREMENT,
        ts              INTEGER NOT NULL,
        event           TEXT NOT NULL,
        tool_name       TEXT,
        level           INTEGER,
        outcome         TEXT NOT NULL,
        cred_id         TEXT,
        handle_prefix   TEXT,
        args_digest_hex TEXT,
        detail          TEXT
    )""",
    "CREATE INDEX IF NOT EXISTS ix_ch_exp ON challenges (expires_at)",
    "CREATE INDEX IF NOT EXISTS ix_se_exp ON sessions (absolute_expires_at)",
]


def abrir(caminho: str) -> sqlite3.Connection:
    """Abre (ou cria) o banco com WAL e schema aplicado.

    check_same_thread=False: a conexao e criada uma vez no startup da API e
    reusada por toda requisicao HTTP, que o FastAPI despacha em threads de
    worker diferentes da thread que abriu a conexao. Sem essa flag, sqlite3
    recusa o acesso ("SQLite objects created in a thread can only be used in
    that same thread") mesmo com WAL ligado.

    ATENCAO -- isso NAO torna o acesso concorrente seguro por si so. O modo
    "serialized" da biblioteca C do SQLite e uma garantia interna dela; ela
    NAO se estende ao cache de prepared statements do modulo sqlite3 do
    Python, que nao e sincronizado entre threads que compartilham uma mesma
    Connection. Threads concorrentes chamando conn.execute() sem exclusao
    mutua podem estourar `sqlite3.InterfaceError: bad parameter or other API
    misuse`. Por isso quem abre a conexao com check_same_thread=False (ex.:
    src/authsvc/api.py) precisa serializar o acesso com um lock proprio --
    esta funcao so remove a trava de thread-origem, nao substitui o lock.
    """
    conn = sqlite3.connect(caminho, isolation_level=None, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    conn.execute("PRAGMA busy_timeout=3000")
    for ddl in MIGRACOES:
        conn.execute(ddl)
    # CREATE TABLE IF NOT EXISTS e um no-op num banco que ja tem a tabela --
    # nao adiciona coluna nova a um schema existente. Qualquer banco criado
    # antes da coluna args_json existir (testes ou deploy real das Tasks
    # 5-12) precisa do ALTER explicito abaixo, ou o primeiro challenges.criar
    # com args_json falha com "no column named args_json".
    _adiciona_coluna_se_faltando(conn, "challenges", "args_json", "TEXT")
    return conn


def _adiciona_coluna_se_faltando(conn: sqlite3.Connection, tabela: str,
                                 coluna: str, tipo: str) -> None:
    existentes = {r[1] for r in conn.execute(f"PRAGMA table_info({tabela})")}
    if coluna not in existentes:
        conn.execute(f"ALTER TABLE {tabela} ADD COLUMN {coluna} {tipo}")
