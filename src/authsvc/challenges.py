"""Challenges de unlock e de confirmacao.

O ponto critico deste modulo e o single-use ser ATOMICO. Ler-depois-gravar
("SELECT used_at; if None: UPDATE") tem uma janela de corrida em que duas
requisicoes simultaneas passam as duas. Por isso o consumo e um UPDATE
condicional unico -- o proprio SQLite serializa, e rowcount diz quem venceu.
"""
import secrets
import sqlite3

TTL = {"unlock": 120, "confirm": 90}


def criar(conn: sqlite3.Connection, kind: str, agora: int, *,
          tool: str | None = None, args_digest: bytes | None = None,
          args_json: str | None = None, mcp_session_id: str | None = None,
          oauth_subject: str | None = None) -> tuple[str, bytes]:
    """Cria um challenge e devolve (challenge_id, webauthn_challenge).

    args_json guarda o MESMO JSON canonico que virou args_digest -- e o que
    a tela de /confirm renderiza para o humano decidir. Ficar em coluna
    propria (em vez de recalcular a partir do digest, que e irreversivel)
    e o que permite a tela mostrar os argumentos sem confiar em nada vindo
    do cliente.
    """
    if kind not in TTL:
        raise ValueError(f"kind invalido: {kind!r}")
    challenge_id = secrets.token_urlsafe(24)      # ~192 bits
    webauthn_challenge = secrets.token_bytes(32)  # 256 bits, exigido pela spec
    conn.execute(
        "INSERT INTO challenges (challenge_id, kind, webauthn_challenge,"
        " tool_name, args_digest, args_json, mcp_session_id, oauth_subject,"
        " created_at, expires_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
        (challenge_id, kind, webauthn_challenge, tool, args_digest, args_json,
         mcp_session_id, oauth_subject, agora, agora + TTL[kind]),
    )
    return challenge_id, webauthn_challenge


def consumir(conn: sqlite3.Connection, challenge_id: str,
             agora: int) -> sqlite3.Row | None:
    """Marca o challenge como usado. Devolve a linha, ou None se invalido.

    UPDATE condicional: `used_at IS NULL AND expires_at >= agora` na propria
    clausula WHERE. Duas chamadas concorrentes -> uma tem rowcount 1, a
    outra 0. Nao ha janela para replay.
    """
    cur = conn.execute(
        "UPDATE challenges SET used_at=? WHERE challenge_id=?"
        " AND used_at IS NULL AND expires_at >= ?",
        (agora, challenge_id, agora),
    )
    if cur.rowcount != 1:
        return None
    return conn.execute(
        "SELECT * FROM challenges WHERE challenge_id=?", (challenge_id,)
    ).fetchone()


def guardar_resultado(conn: sqlite3.Connection, challenge_id: str,
                      payload: bytes, agora: int) -> None:
    """Guarda o handle/token que o gateway vai retirar uma unica vez."""
    conn.execute("UPDATE challenges SET payload=? WHERE challenge_id=?",
                 (payload, challenge_id))


def retirar_resultado(conn: sqlite3.Connection, challenge_id: str,
                      agora: int) -> bytes | None:
    """Entrega o payload UMA vez. Depois disso, sempre None.

    E APAGA o payload na entrega. Ele carrega o handle (ou o token de
    confirmacao) em CLARO -- e a unica linha do banco que os contem assim.
    sessions.py guarda so o SHA-256 justamente para que um dump do banco nao
    destrave nada; deixar o claro aqui depois de entregue anularia isso, e a
    tabela de challenges nao e purgada por ninguem.
    """
    cur = conn.execute(
        "UPDATE challenges SET result_taken_at=? WHERE challenge_id=?"
        " AND payload IS NOT NULL AND result_taken_at IS NULL",
        (agora, challenge_id),
    )
    if cur.rowcount != 1:
        return None
    linha = conn.execute(
        "SELECT payload FROM challenges WHERE challenge_id=?",
        (challenge_id,)).fetchone()
    # So o vencedor do UPDATE condicional acima chega aqui, e a condicao
    # `result_taken_at IS NULL` ja fechou a porta para todo mundo -- apagar
    # depois de ler nao corre com ninguem.
    conn.execute("UPDATE challenges SET payload=NULL WHERE challenge_id=?",
                 (challenge_id,))
    return linha["payload"]


def purgar_expiradas(conn: sqlite3.Connection, agora: int) -> int:
    """Apaga o payload de challenges expiradas nunca retiradas.

    Se o gateway aprova a cerimonia mas nunca chama retirar_resultado (ex.:
    o modelo desistiu, ou o usuario aprovou tarde demais), o handle/token em
    claro fica em `payload` indefinidamente -- ninguem mais purga essa
    tabela. Chamado no start, mesmo espirito de sessions.purgar.
    """
    cur = conn.execute(
        "UPDATE challenges SET payload=NULL WHERE payload IS NOT NULL"
        " AND expires_at < ?", (agora,))
    return cur.rowcount
