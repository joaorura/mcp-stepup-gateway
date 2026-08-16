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

    O \\x00 entre tool e args e um separador que nenhum dos dois pode conter
    (o nome da tool e identificador; o JSON escapa nulos), o que impede
    confusao de fronteira entre os dois campos.
    """
    mensagem = tool.encode("utf-8") + b"\x00" + canonicalizar(args)
    return hmac.new(chave, mensagem, hashlib.sha256).digest()


def confere(esperado: bytes, recebido: bytes) -> bool:
    """Comparacao em tempo constante. Nunca use == aqui."""
    return hmac.compare_digest(esperado, recebido)
