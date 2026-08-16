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
    """Sem separador nao-ambiguo, calcular('ab', {}) e calcular('a', {'b':...})
    poderiam colidir. Este teste trava o formato."""
    assert digest.calcular(CHAVE, "ab", {}) != digest.calcular(CHAVE, "a", {"b": {}})
