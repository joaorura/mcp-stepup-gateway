"""Renderizacao das telas com headers de seguranca obrigatorios.

Sem template engine: tres telas, substituicao simples, escape explicito. Uma
dependencia a menos e uma superficie a menos.

CSP sem 'unsafe-inline' em script-src: o JS de WebAuthn vive em arquivo
proprio servido do mesmo host. Isso e o que impede que um argumento de tool
injetado vire script executavel na tela de confirmacao.
"""
import html
import pathlib

from fastapi.responses import HTMLResponse

WEB = pathlib.Path(__file__).resolve().parents[2] / "web"

CSP = ("default-src 'self'; script-src 'self'; style-src 'self'; "
       "img-src 'self'; connect-src 'self'; frame-ancestors 'none'; "
       "base-uri 'none'; form-action 'self'")

HEADERS = {
    "Content-Security-Policy": CSP,
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}


def render(nome: str, status: int = 200, **ctx) -> HTMLResponse:
    """Substitui {{chave}} pelo valor ESCAPADO. Nunca insira HTML cru aqui."""
    corpo = (WEB / nome).read_text(encoding="utf-8")
    for chave, valor in ctx.items():
        corpo = corpo.replace("{{" + chave + "}}", html.escape(str(valor)))
    return HTMLResponse(corpo, status_code=status, headers=HEADERS)
