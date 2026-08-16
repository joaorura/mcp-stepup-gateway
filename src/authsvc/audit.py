"""Log de auditoria com redacao obrigatoria.

A redacao NAO e responsabilidade de quem chama. Este modulo recebe o handle
inteiro e o digest cru, e e ele quem decide o que vira coluna. Se a redacao
dependesse do chamador, uma chamada esquecida vazaria um handle valido para
sempre num arquivo de log.
"""
import sqlite3


def prefixo(handle: str | None) -> str | None:
    """8 primeiros caracteres -- suficiente para correlacionar, insuficiente
    para usar. Um handle tem ~43 caracteres de entropia."""
    return handle[:8] if handle else None


def registrar(conn: sqlite3.Connection, agora: int, evento: str,
              resultado: str, *, tool: str | None = None,
              nivel: int | None = None, cred_id: str | None = None,
              handle: str | None = None, args_digest: bytes | None = None,
              detalhe: str | None = None) -> None:
    conn.execute(
        "INSERT INTO audit_log (ts, event, tool_name, level, outcome,"
        " cred_id, handle_prefix, args_digest_hex, detail)"
        " VALUES (?,?,?,?,?,?,?,?,?)",
        (agora, evento, tool, nivel, resultado, cred_id, prefixo(handle),
         args_digest.hex() if args_digest else None, detalhe),
    )
