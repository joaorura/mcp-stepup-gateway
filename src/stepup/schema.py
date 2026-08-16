"""Envelope de autenticacao carregado nos argumentos da tool.

O upstream NUNCA ve estes campos: o middleware os remove antes de repassar.
Do ponto de vista do MCP protegido, nada mudou.

Por que o handle viaja como argumento e nao como header: headers MCP nao
sao controlaveis pelo modelo, e o handle precisa ser carregado pelo CONTEXTO
DA CONVERSA -- e exatamente isso que impede a Pessoa B, em outra conversa,
de usa-lo. Ver §5 da spec.
"""
import copy

CAMPO_AUTH = "_stepup_auth"
CAMPO_CONFIRM = "_stepup_confirm"

_DESC_AUTH = ("Handle de sessao do vault, obtido em auth_check. "
              "Se voce nao tem um, chame auth_unlock primeiro.")
_DESC_CONFIRM = ("Token de confirmacao para esta operacao especifica, "
                 "obtido em auth_check apos o humano aprovar no browser.")


def injetar(schema: dict, nivel: int) -> dict:
    """Devolve uma copia do schema com os campos exigidos pelo nivel.

    Copia sempre, mesmo em nivel <= 0: o retorno alimenta list_tools do
    middleware, que roda contra o registry compartilhado de tools. Devolver
    a mesma referencia seria uma armadilha de aliasing -- qualquer consumidor
    que trate o retorno como isolado (cache, metadados por request) mutaria
    o dict original compartilhado entre sessoes.
    """
    novo = copy.deepcopy(schema)
    if nivel <= 0:
        return novo
    props = novo.setdefault("properties", {})
    req = novo.setdefault("required", [])

    props[CAMPO_AUTH] = {"type": "string", "description": _DESC_AUTH}
    if CAMPO_AUTH not in req:
        req.append(CAMPO_AUTH)

    if nivel >= 2:
        # Opcional de proposito: a primeira chamada chega SEM confirmacao e
        # e ela que dispara o fluxo CONFIRMATION_REQUIRED.
        props[CAMPO_CONFIRM] = {"type": "string", "description": _DESC_CONFIRM}
    return novo


def extrair(args: dict) -> tuple[dict, str | None, str | None]:
    """Separa o envelope dos argumentos reais, sem mutar a entrada."""
    limpos = {k: v for k, v in (args or {}).items()
              if k not in (CAMPO_AUTH, CAMPO_CONFIRM)}
    handle = (args or {}).get(CAMPO_AUTH) or None
    confirm = (args or {}).get(CAMPO_CONFIRM) or None
    return limpos, handle, confirm
