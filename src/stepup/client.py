"""Unico ponto do gateway que fala com o auth-service.

Toda falha vira ErroAuthService. O middleware traduz isso em NEGACAO, nunca
em permissao: se o servico de autorizacao esta fora do ar, a resposta
correta e barrar, nao passar. Fail closed.
"""
import httpx


class ErroAuthService(Exception):
    """Falha de comunicacao ou resposta invalida do auth-service."""


class AuthClient:
    def __init__(self, base_url: str, gateway_key: str, timeout: float = 5.0):
        self._base = base_url.rstrip("/")
        self._headers = {"X-Gateway-Key": gateway_key}
        self._timeout = timeout

    async def _pedir(self, metodo: str, rota: str, **kwargs) -> dict:
        try:
            async with httpx.AsyncClient(timeout=self._timeout) as cli:
                r = await cli.request(metodo, self._base + rota,
                                      headers=self._headers, **kwargs)
                r.raise_for_status()
                corpo = r.json()
        except Exception as e:
            raise ErroAuthService(f"{type(e).__name__}") from e
        # JSON valido mas com formato inesperado (ex: lista/escalar) tambem e
        # falha de comunicacao: sem isso um .get() em chamador viraria
        # excecao crua, furando o fail-closed.
        if not isinstance(corpo, dict):
            raise ErroAuthService("resposta do auth-service nao e um objeto JSON")
        return corpo

    async def criar_challenge(self, kind: str, *, tool: str | None = None,
                              args: dict | None = None,
                              mcp_session_id: str | None = None,
                              oauth_subject: str | None = None) -> dict:
        return await self._pedir("POST", "/internal/challenges", json={
            "kind": kind, "tool": tool, "args": args,
            "mcp_session_id": mcp_session_id, "oauth_subject": oauth_subject})

    async def resultado(self, challenge_id: str) -> dict:
        return await self._pedir(
            "GET", f"/internal/challenges/{challenge_id}/result")

    async def verificar_sessao(self, handle: str, tool: str,
                               oauth_subject: str,
                               mcp_session_id: str | None = None) -> dict:
        return await self._pedir("POST", "/internal/sessions/verify", json={
            "handle": handle, "tool": tool, "oauth_subject": oauth_subject,
            "mcp_session_id": mcp_session_id})

    async def consumir_confirmacao(self, token: str, tool: str,
                                   args: dict) -> bool:
        d = await self._pedir("POST", "/internal/confirmations/consume",
                              json={"token": token, "tool": tool, "args": args})
        return bool(d.get("ok"))
