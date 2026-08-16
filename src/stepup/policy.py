# src/stepup/policy.py
"""Politica de autorizacao: nome de tool -> nivel exigido.

Funcao pura, sem I/O alem de ler o YAML uma vez na inicializacao. Isso e
proposital: a decisao de autorizacao precisa ser trivialmente testavel e
auditavel a olho nu.

Deny-by-default: uma tool que ninguem classificou cai no nivel 2. Se o MCP
upstream ganhar uma ferramenta nova numa atualizacao, ela chega protegida,
nao aberta.
"""
from dataclasses import dataclass
from fnmatch import fnmatchcase

import yaml

NIVEIS_VALIDOS = (0, 1, 2)


@dataclass(frozen=True)
class Policy:
    prefix: str
    default_level: int
    regras: tuple[tuple[str, int], ...]
    rate_limit_l1: tuple[int, int]

    def nivel(self, tool: str) -> int:
        """Primeira regra que casa vence; sem match, default_level."""
        for padrao, nivel in self.regras:
            if fnmatchcase(tool, padrao):
                return nivel
        return self.default_level


def carregar(caminho: str) -> Policy:
    with open(caminho, encoding="utf-8") as f:
        bruto = yaml.safe_load(f) or {}

    default_level = int(bruto.get("default_level", 2))
    if default_level not in NIVEIS_VALIDOS:
        raise ValueError(f"nivel invalido em default_level: {default_level}")

    regras = []
    for regra in bruto.get("rules") or []:
        nivel = int(regra["level"])
        if nivel not in NIVEIS_VALIDOS:
            raise ValueError(f"nivel invalido para {regra['match']!r}: {nivel}")
        regras.append((str(regra["match"]), nivel))

    rl = (bruto.get("rate_limits") or {}).get("level_1") or {}
    return Policy(
        prefix=str(bruto.get("prefix", "vault")),
        default_level=default_level,
        regras=tuple(regras),
        rate_limit_l1=(int(rl.get("calls", 60)), int(rl.get("window_s", 300))),
    )
