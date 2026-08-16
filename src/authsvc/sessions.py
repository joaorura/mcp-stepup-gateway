# src/authsvc/sessions.py
"""Ciclo de vida do handle de capacidade.

O handle e a unica coisa deste sistema que a LLM chega a ver. Por isso ele
vale APENAS nivel 1 (leitura) -- nunca eleva para nivel 2. Ver §9 e §14 da
spec para o raciocinio completo.

O handle em claro existe em dois lugares e so: na resposta do auth_check e
no contexto da conversa. No banco fica so o SHA-256 -- um dump do banco nao
destrava nada.
"""
import hashlib
import secrets
import sqlite3
from dataclasses import dataclass

TTL_ABSOLUTO = 900
TTL_IDLE = 300


@dataclass(frozen=True)
class Veredito:
    valido: bool
    motivo: str
    expira_em: int = 0
    credential_id: str | None = None


def _hash(handle: str) -> bytes:
    return hashlib.sha256(handle.encode("utf-8")).digest()


def criar(conn: sqlite3.Connection, credential_id: str, oauth_subject: str,
          agora: int, *, mcp_session_id: str | None = None) -> str:
    """Cria a sessao e devolve o handle em claro. Chame isto UMA vez."""
    handle = "vh_" + secrets.token_urlsafe(32)  # 256 bits
    conn.execute(
        "INSERT INTO sessions (handle_sha256, credential_id, oauth_subject,"
        " mcp_session_id, created_at, absolute_expires_at, idle_expires_at)"
        " VALUES (?,?,?,?,?,?,?)",
        (_hash(handle), credential_id, oauth_subject, mcp_session_id,
         agora, agora + TTL_ABSOLUTO, agora + TTL_IDLE),
    )
    return handle


def verificar(conn: sqlite3.Connection, handle: str, oauth_subject: str,
              agora: int, *, mcp_session_id: str | None = None) -> Veredito:
    """Valida o handle e, se valido, renova o idle timeout.

    A ordem das checagens importa para o audit log: queremos distinguir
    "expirou" de "identidade errada" de "transporte errado", porque as tres
    significam coisas diferentes na investigacao de um incidente.
    """
    linha = conn.execute(
        "SELECT * FROM sessions WHERE handle_sha256=?", (_hash(handle),)
    ).fetchone()
    if linha is None:
        return Veredito(False, "no_session")
    if linha["revoked_at"] is not None:
        return Veredito(False, "revoked")
    if agora > linha["absolute_expires_at"]:
        return Veredito(False, "expired")
    if agora > linha["idle_expires_at"]:
        return Veredito(False, "idle_timeout")
    if linha["oauth_subject"] != oauth_subject:
        return Veredito(False, "identity_mismatch")
    # Binding de transporte so vale se a sessao NASCEU com um. Sessoes sem
    # binding aceitam qualquer transporte -- o handle carrega o escopo.
    if linha["mcp_session_id"] and linha["mcp_session_id"] != mcp_session_id:
        return Veredito(False, "transport_mismatch")

    novo_idle = min(agora + TTL_IDLE, linha["absolute_expires_at"])
    conn.execute("UPDATE sessions SET idle_expires_at=? WHERE handle_sha256=?",
                 (novo_idle, _hash(handle)))
    return Veredito(True, "ok",
                    expira_em=linha["absolute_expires_at"] - agora,
                    credential_id=linha["credential_id"])


def revogar_todas(conn: sqlite3.Connection, agora: int) -> int:
    cur = conn.execute("UPDATE sessions SET revoked_at=? WHERE revoked_at IS NULL",
                       (agora,))
    return cur.rowcount


def purgar(conn: sqlite3.Connection) -> int:
    """Remove TODAS as sessoes (vivas e mortas) -- SESSION_PURGE_ON_START=true
    (spec §9.4). Wipe incondicional, nao selecao por expiracao: so chamar no
    start/manutencao, nunca em job periodico durante operacao normal, sob
    pena de derrubar sessoes ativas.
    """
    cur = conn.execute("DELETE FROM sessions")
    return cur.rowcount
