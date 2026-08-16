from src.authsvc.ratelimit import Janela


def test_permite_ate_o_limite():
    j = Janela(chamadas=3, janela_s=100)
    assert [j.permite("k", 0) for _ in range(3)] == [True, True, True]


def test_bloqueia_acima_do_limite():
    j = Janela(chamadas=3, janela_s=100)
    for _ in range(3):
        j.permite("k", 0)
    assert j.permite("k", 0) is False


def test_janela_desliza():
    j = Janela(chamadas=2, janela_s=100)
    j.permite("k", 0)
    j.permite("k", 50)
    assert j.permite("k", 60) is False
    assert j.permite("k", 101) is True   # a de t=0 saiu da janela


def test_chaves_sao_independentes():
    j = Janela(chamadas=1, janela_s=100)
    assert j.permite("a", 0) is True
    assert j.permite("b", 0) is True
    assert j.permite("a", 0) is False
