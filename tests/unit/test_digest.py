import pytest

from src.authsvc import digest

CHAVE = b"k" * 32


def test_ordem_das_chaves_nao_muda_o_digest():
    a = digest.calcular(CHAVE, "t", {"x": 1, "y": 2})
    b = digest.calcular(CHAVE, "t", {"y": 2, "x": 1})
    assert a == b


def test_tool_diferente_muda_o_digest():
    assert digest.calcular(CHAVE, "read_note", {"id": "a"}) != \
           digest.calcular(CHAVE, "read_secret", {"id": "a"})


def test_argumento_diferente_muda_o_digest():
    assert digest.calcular(CHAVE, "t", {"id": "a"}) != \
           digest.calcular(CHAVE, "t", {"id": "b"})


def test_campos_stepup_sao_excluidos():
    """O handle muda a cada sessao; se entrasse no digest, a confirmacao
    nunca casaria com a re-execucao."""
    assert digest.calcular(CHAVE, "t", {"id": "a"}) == \
           digest.calcular(CHAVE, "t", {"id": "a",
                                        "_stepup_auth": "vh_x",
                                        "_stepup_confirm": "ct_y"})


def test_aninhado_e_estavel():
    a = digest.calcular(CHAVE, "t", {"f": {"b": 2, "a": 1}, "l": [3, 1]})
    b = digest.calcular(CHAVE, "t", {"f": {"a": 1, "b": 2}, "l": [3, 1]})
    assert a == b


def test_ordem_de_lista_importa():
    """Lista e dado posicional: [3,1] nao e [1,3]."""
    assert digest.calcular(CHAVE, "t", {"l": [3, 1]}) != \
           digest.calcular(CHAVE, "t", {"l": [1, 3]})


def test_chave_diferente_muda_o_digest():
    assert digest.calcular(CHAVE, "t", {"a": 1}) != \
           digest.calcular(b"z" * 32, "t", {"a": 1})


def test_tem_32_bytes():
    assert len(digest.calcular(CHAVE, "t", {})) == 32


def test_confere_e_verdadeiro_para_iguais():
    d = digest.calcular(CHAVE, "t", {"a": 1})
    assert digest.confere(d, d) is True


def test_confere_e_falso_para_diferentes():
    assert digest.confere(digest.calcular(CHAVE, "t", {"a": 1}),
                          digest.calcular(CHAVE, "t", {"a": 2})) is False


def test_confusao_de_separador():
    """Caso classico de confusao de fronteira entre tool e args.

    ATENCAO: este teste sozinho NAO trava o separador -- ele passa mesmo com
    separador vazio, porque b'ab{}' ja difere de b'a{"b":{}}' por si so. Quem
    de fato exercita a injetividade sao os dois testes seguintes.
    """
    assert digest.calcular(CHAVE, "ab", {}) != digest.calcular(CHAVE, "a", {"b": {}})


def test_nul_no_argumento_nao_quebra_a_fronteira():
    """Injetividade depende de canonicalizar() nunca emitir 0x00 cru."""
    assert b"\x00" not in digest.canonicalizar({"a\x00b": "c\x00d"})


def test_nome_de_tool_com_nul_nao_engole_a_fronteira():
    """Corte no ULTIMO 0x00: vale mesmo com tool hostil."""
    assert digest.calcular(CHAVE, "a\x00{}", {}) != digest.calcular(CHAVE, "a", {})


def test_vetor_conhecido_trava_o_formato_na_wire():
    """O digest e persistido em SQLite e comparado entre processos: mudar
    separators/sort_keys/ensure_ascii invalidaria tudo que ja esta gravado."""
    assert digest.canonicalizar({"b": 1, "a": [2, {"d": 3, "c": 4}]}) == \
           b'{"a":[2,{"c":4,"d":3}],"b":1}'
    # Caso nao-ascii: sem ele, trocar ensure_ascii=False por True passaria
    # despercebido e invalidaria todo digest com acento ja gravado.
    assert digest.canonicalizar({"n": "acao-ção"}) == \
           b'{"n":"acao-\xc3\xa7\xc3\xa3o"}'
    assert digest.calcular(CHAVE, "t", {"a": 1}).hex() == \
           "da7f65b23272d54eadb9940e9c8017ed005f7be47bd76cebd5ae775cf7b2e545"


def test_chave_curta_e_recusada():
    """HMAC so protege contra pre-computacao se a chave tiver entropia."""
    with pytest.raises(ValueError):
        digest.calcular(b"ab", "t", {"a": 1})
    assert len(digest.calcular(b"k" * 32, "t", {"a": 1})) == 32
