"""Janela deslizante em memoria.

Em memoria e nao em SQLite de proposito: rate limit e uma heuristica de
contencao, nao um controle de integridade. Perder o estado no restart e
aceitavel; pagar um write no banco em toda tool call, nao.
"""
from collections import defaultdict, deque
from dataclasses import dataclass, field


@dataclass
class Janela:
    chamadas: int
    janela_s: int
    _eventos: dict[str, deque] = field(
        default_factory=lambda: defaultdict(deque))

    def permite(self, chave: str, agora: int) -> bool:
        """Registra a tentativa e diz se ela cabe na janela."""
        fila = self._eventos[chave]
        limite = agora - self.janela_s
        while fila and fila[0] <= limite:
            fila.popleft()
        if len(fila) >= self.chamadas:
            return False
        fila.append(agora)
        return True
