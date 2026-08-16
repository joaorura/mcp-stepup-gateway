"""As tres tools de nivel 0, sempre disponiveis.

O texto de `instructions` importa tanto quanto o codigo: e ele que ensina o
agente a NAO pedir credencial ao usuario. Um agente bem-intencionado que
peca "me diga sua senha" quebraria o principio central do projeto -- a
credencial nunca passa pelo contexto da LLM.
"""
from typing import Callable

from src.stepup.client import AuthClient, ErroAuthService

_INSTRUCAO_UNLOCK = (
    "Mostre esta URL ao usuario e peca que ele a abra e aprove com a passkey "
    "dele. NUNCA peca nenhum dado de acesso ou credencial no chat -- a "
    "aprovacao acontece inteiramente no browser, com a passkey do usuario. "
    "Depois que ele confirmar, chame auth_check com este challenge_id para "
    "obter o handle de sessao."
)

_INSTRUCAO_INDISPONIVEL = "Servico de autenticacao indisponivel."


async def _unlock(cliente, contexto: Callable[[], dict]) -> dict:
    ctx = contexto()
    d = await cliente.criar_challenge(
        "unlock", mcp_session_id=ctx.get("mcp_session_id"),
        oauth_subject=ctx.get("oauth_subject"))
    # d e so garantido ser um dict (AuthClient nao garante as chaves) -- sem
    # os campos essenciais nao ha como montar a URL, entao falha fechado.
    challenge_id, url = d.get("challenge_id"), d.get("url")
    if not challenge_id or not url:
        return {"status": "AUTH_SERVICE_UNAVAILABLE",
                "instructions": _INSTRUCAO_INDISPONIVEL}
    return {"status": "AUTH_REQUIRED", "reason": "no_session",
            "challenge_id": challenge_id, "auth_url": url,
            "expires_in": d.get("expires_in", 0), "next_step": "auth_check",
            "instructions": _INSTRUCAO_UNLOCK}


async def _check(cliente, challenge_id: str) -> dict:
    d = await cliente.resultado(challenge_id)
    if d.get("status") != "confirmed":
        return {"authenticated": False, "status": "pending",
                "instructions": "Ainda nao aprovado. Aguarde e tente de novo."}
    valor = d.get("value")
    if not isinstance(valor, str) or not valor:
        # confirmado mas sem valor (ou com tipo errado) e resposta malformada
        # do auth-service -- nao ha handle/token para entregar, entao nao
        # autentica. startswith() so e seguro depois deste isinstance.
        return {"authenticated": False, "status": "unavailable"}
    chave = "auth_handle" if valor.startswith("vh_") else "confirmation_token"
    return {"authenticated": True, "status": "confirmed", chave: valor}


async def _status(cliente, handle: str | None,
                   contexto: Callable[[], dict]) -> dict:
    if not handle:
        return {"authenticated": False, "reason": "no_session"}
    ctx = contexto()
    d = await cliente.verificar_sessao(
        handle, "auth_status", ctx.get("oauth_subject"),
        mcp_session_id=ctx.get("mcp_session_id"))
    return {"authenticated": bool(d.get("valid")),
            "reason": d.get("reason", "unknown"),
            "expires_in": d.get("expires_in", 0)}


def registrar(mcp, cliente: AuthClient, prefix: str,
              contexto: Callable[[], dict]) -> None:
    """Registra as tres tools L0 no servidor FastMCP."""

    @mcp.tool(name=f"{prefix}_auth_unlock")
    async def auth_unlock() -> dict:
        """Inicia a autenticacao do vault. Devolve a URL que o usuario deve abrir."""
        try:
            return await _unlock(cliente, contexto)
        except ErroAuthService:
            return {"status": "AUTH_SERVICE_UNAVAILABLE",
                    "instructions": _INSTRUCAO_INDISPONIVEL}

    @mcp.tool(name=f"{prefix}_auth_check")
    async def auth_check(challenge_id: str) -> dict:
        """Consulta um challenge. Entrega o handle ou token UMA unica vez."""
        try:
            return await _check(cliente, challenge_id)
        except ErroAuthService:
            return {"authenticated": False, "status": "unavailable"}

    @mcp.tool(name=f"{prefix}_auth_status")
    async def auth_status(auth_handle: str = "") -> dict:
        """Diz se o handle informado ainda tem sessao viva."""
        try:
            return await _status(cliente, auth_handle or None, contexto)
        except ErroAuthService:
            return {"authenticated": False, "reason": "unavailable"}
