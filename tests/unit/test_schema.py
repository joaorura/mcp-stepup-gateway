from src.stepup import schema

BASE = {"type": "object",
        "properties": {"query": {"type": "string"}},
        "required": ["query"]}


def test_nivel_0_nao_muda_nada():
    assert schema.injetar(BASE, 0) == BASE


def test_nivel_0_devolve_copia_nao_a_mesma_referencia():
    original = {"type": "object", "properties": {}, "required": []}
    resultado = schema.injetar(original, 0)
    assert resultado == original
    assert resultado is not original


def test_nivel_1_adiciona_auth_obrigatorio():
    s = schema.injetar(BASE, 1)
    assert "_stepup_auth" in s["properties"]
    assert "_stepup_auth" in s["required"]
    assert "_stepup_confirm" not in s["properties"]


def test_nivel_2_adiciona_os_dois():
    s = schema.injetar(BASE, 2)
    assert {"_stepup_auth", "_stepup_confirm"} <= set(s["properties"])
    assert "_stepup_auth" in s["required"]
    # confirm e opcional: a PRIMEIRA chamada vem sem ele, de proposito --
    # e ela que dispara o CONFIRMATION_REQUIRED.
    assert "_stepup_confirm" not in s["required"]


def test_nao_muta_o_original():
    original = {"type": "object", "properties": {}, "required": []}
    copia = {"type": "object", "properties": {}, "required": []}
    schema.injetar(original, 2)
    assert original == copia


def test_schema_sem_required_ganha_a_chave():
    s = schema.injetar({"type": "object", "properties": {}}, 1)
    assert s["required"] == ["_stepup_auth"]


def test_extrair_separa_e_limpa():
    args, h, c = schema.extrair({"query": "x", "_stepup_auth": "vh_1",
                                 "_stepup_confirm": "ct_2"})
    assert args == {"query": "x"}
    assert (h, c) == ("vh_1", "ct_2")


def test_extrair_sem_campos_devolve_none():
    args, h, c = schema.extrair({"query": "x"})
    assert (args, h, c) == ({"query": "x"}, None, None)


def test_extrair_nao_muta_o_original():
    original = {"query": "x", "_stepup_auth": "vh_1"}
    schema.extrair(original)
    assert "_stepup_auth" in original


def test_extrair_ignora_valor_vazio():
    _, h, _ = schema.extrair({"_stepup_auth": ""})
    assert h is None
