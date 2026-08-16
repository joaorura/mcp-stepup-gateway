def test_pacotes_importaveis():
    import src.stepup, src.authsvc
    assert src.stepup is not None
    assert src.authsvc is not None
