# tests/unit/test_policy.py
import pytest
from src.stepup import policy

YAML = """
prefix: vault
default_level: 2
rules:
  - { match: "vault_status",  level: 0 }
  - { match: "*_search",      level: 1 }
  - { match: "*_read_note",   level: 1 }
  - { match: "*_read_secret", level: 2 }
  - { match: "*_write*",      level: 2 }
rate_limits:
  level_1: { calls: 60, window_s: 300 }
"""


@pytest.fixture
def p(tmp_path):
    f = tmp_path / "policy.yaml"
    f.write_text(YAML, encoding="utf-8")
    return policy.carregar(str(f))


def test_casa_regra_exata(p):
    assert p.nivel("vault_status") == 0


def test_casa_glob(p):
    assert p.nivel("obsidian_search") == 1
    assert p.nivel("obsidian_read_note") == 1


def test_tool_desconhecida_cai_no_default_restritivo(p):
    assert p.nivel("tool_que_nunca_vi") == 2


def test_primeira_regra_que_casa_vence(p):
    # "x_write_search" casa tanto "*_write*" quanto "*_search"; como
    # "*_search" (nivel 1) vem declarada antes de "*_write*" (nivel 2),
    # a PRIMEIRA regra que casa deve vencer.
    assert p.nivel("x_write_search") == 1


def test_escrita_e_nivel_2(p):
    assert p.nivel("obsidian_write_note") == 2


def test_expoe_prefix_e_rate_limit(p):
    assert p.prefix == "vault"
    assert p.rate_limit_l1 == (60, 300)


def test_default_level_ausente_e_2(tmp_path):
    f = tmp_path / "p.yaml"
    f.write_text("prefix: v\nrules: []\n", encoding="utf-8")
    assert policy.carregar(str(f)).nivel("qualquer") == 2


def test_nivel_invalido_falha_ao_carregar(tmp_path):
    f = tmp_path / "p.yaml"
    f.write_text('prefix: v\nrules:\n  - { match: "a", level: 9 }\n',
                 encoding="utf-8")
    with pytest.raises(ValueError, match="nivel"):
        policy.carregar(str(f))
