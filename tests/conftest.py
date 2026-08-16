"""Fixtures compartilhadas.

O tempo e SEMPRE injetado, nunca lido de time.time() dentro do codigo
testado -- senao testes de expiracao viram testes de relogio.
"""
import pytest

AGORA = 1755360000  # 2025-08-16T12:00:00Z, fixo


@pytest.fixture
def now() -> int:
    return AGORA
