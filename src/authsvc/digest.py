"""Digest canonico dos argumentos de uma tool call.

Este e o controle que impede o ataque mais perigoso do sistema: prompt
injection fazendo o humano confirmar uma operacao inocua e o agente
executar outra. A confirmacao e amarrada a ESTE digest; se os argumentos
mudarem entre confirmar e executar, o consumo falha.

Decisoes deliberadas:

- Os campos _stepup_* sao EXCLUIDOS. Eles nao sao argumentos da tool -- sao
  o envelope de autenticacao, e mudam a cada sessao. Inclui-los faria a
  confirmacao nunca casar com a re-execucao.
- Dicionarios sao ordenados por chave (a ordem de um dict JSON nao carrega
  significado); listas NAO sao (a ordem de uma lista carrega).
- HMAC em vez de hash puro: sem a chave do servidor, um atacante que
  controle os argumentos nao consegue pre-computar digests validos.
"""
import hashlib
import hmac
import json

CAMPOS_STEPUP = frozenset({"_stepup_auth", "_stepup_confirm"})


def canonicalizar(args: dict) -> bytes:
    """Serializa os argumentos de forma deterministica, sem campos _stepup_*."""
    limpo = {k: v for k, v in (args or {}).items() if k not in CAMPOS_STEPUP}
    return json.dumps(
        limpo, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def calcular(chave: bytes, tool: str, args: dict) -> bytes:
    """HMAC-SHA256 sobre tool e argumentos canonicos.

    Sobre o separador \\x00 -- a garantia real e mais estreita do que parece,
    e mexer nela quebra a injetividade sem quebrar teste nenhum:

    NAO e verdade que "nenhum dos dois lados contem \\x00". O nome da tool vem
    do campo `name` do tools/call, e um atacante pode mandar "a\\x00b", que
    vira um 0x00 cru na mensagem. Quem garante a injetividade e so a metade
    dos ARGS: o JSON canonico provadamente nunca emite 0x00 cru (json escapa
    caracteres de controle como \\u0000 mesmo com ensure_ascii=False). Logo a
    mensagem se decompoe unicamente cortando no ULTIMO 0x00 -- prefixo e a
    tool, sufixo e o JSON -- e isso vale mesmo com NUL no nome da tool.

    Portanto: nao troque este separador nem corte no PRIMEIRO 0x00.
    """
    # Chave curta tornaria o HMAC pre-computavel por forca bruta, anulando a
    # unica razao de usar HMAC em vez de hash puro.
    if len(chave) < 32:
        raise ValueError("chave HMAC precisa de pelo menos 32 bytes (256 bits)")
    mensagem = tool.encode("utf-8") + b"\x00" + canonicalizar(args)
    return hmac.new(chave, mensagem, hashlib.sha256).digest()


def confere(esperado: bytes, recebido: bytes) -> bool:
    """Comparacao em tempo constante. Nunca use == aqui."""
    return hmac.compare_digest(esperado, recebido)
