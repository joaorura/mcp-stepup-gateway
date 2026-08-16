"""Tokens de confirmacao transacional.

Um token autoriza UMA execucao de UMA tool com UM conjunto exato de
argumentos, dentro de 60 segundos. Ele nao e uma sessao, nao renova nada e
nao eleva nivel nenhum.

Detalhe deliberado: uma tentativa com digest ERRADO nao consome o token. Se
consumisse, qualquer conteudo injetado poderia queimar a confirmacao
legitima do dono chamando a tool com argumentos errados de proposito --
negacao de servico trivial. Digest errado falha e o token continua valido
ate expirar.
"""
import hashlib
import secrets
import sqlite3

from src.authsvc.digest import confere

TTL = 60


def _hash(token: str) -> bytes:
    return hashlib.sha256(token.encode("utf-8")).digest()


def emitir(conn: sqlite3.Connection, tool: str, args_digest: bytes,
           agora: int) -> str:
    token = "ct_" + secrets.token_urlsafe(32)
    conn.execute(
        "INSERT INTO confirmations (token_sha256, args_digest, tool_name,"
        " expires_at) VALUES (?,?,?,?)",
        (_hash(token), args_digest, tool, agora + TTL),
    )
    return token


def consumir(conn: sqlite3.Connection, token: str, tool: str,
             args_digest: bytes, agora: int) -> bool:
    """Valida tool + digest e, so entao, consome atomicamente."""
    linha = conn.execute(
        "SELECT args_digest, tool_name, expires_at, consumed_at"
        " FROM confirmations WHERE token_sha256=?", (_hash(token),)
    ).fetchone()
    if linha is None:
        return False
    if linha["consumed_at"] is not None or agora > linha["expires_at"]:
        return False
    if linha["tool_name"] != tool:
        return False
    if not confere(bytes(linha["args_digest"]), args_digest):
        return False

    # UPDATE condicional unico: `consumed_at IS NULL` na propria clausula
    # WHERE. Duas chamadas concorrentes -> uma tem rowcount 1, a outra 0.
    # Nao ha janela de leitura-depois-escrita para replay.
    cur = conn.execute(
        "UPDATE confirmations SET consumed_at=? WHERE token_sha256=?"
        " AND consumed_at IS NULL", (agora, _hash(token)))
    return cur.rowcount == 1
