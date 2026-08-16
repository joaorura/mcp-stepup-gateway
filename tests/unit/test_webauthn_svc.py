import pytest
from src.authsvc import store, webauthn_svc as w

CFG = w.Config(rp_id="auth.exemplo.net", rp_name="Vault",
               origin="https://auth.exemplo.net")


@pytest.fixture
def conn(tmp_path):
    return store.abrir(str(tmp_path / "t.db"))


def test_opcoes_registro_exigem_user_verification():
    o = w.opcoes_registro(CFG, b"c" * 32, [])
    assert o["authenticatorSelection"]["userVerification"] == "required"


def test_opcoes_registro_excluem_credenciais_ja_registradas():
    o = w.opcoes_registro(CFG, b"c" * 32, ["AAAA"])
    assert any(e["id"] == "AAAA" for e in o["excludeCredentials"])


def test_opcoes_asserção_exigem_user_verification():
    o = w.opcoes_asserção(CFG, b"c" * 32, ["AAAA"])
    assert o["userVerification"] == "required"


def test_asserção_de_credencial_desconhecida_falha(conn):
    with pytest.raises(w.ErroWebAuthn, match="desconhecida"):
        w.verificar_asserção(conn, CFG, b"c" * 32,
                             {"id": "NAO_REGISTRADA", "rawId": "x",
                              "type": "public-key", "response": {}}, 1)


def test_sign_count_regredindo_e_rejeitado(conn, now, monkeypatch):
    """Deteccao de autenticador clonado (§20 da spec)."""
    conn.execute(
        "INSERT INTO credentials (credential_id, public_key, sign_count,"
        " created_at) VALUES ('AAAA', X'00', 10, ?)", (now,))

    class FakeVerificacao:
        new_sign_count = 5  # regrediu

    monkeypatch.setattr(w, "_verificar_com_lib", lambda *a, **k: FakeVerificacao())
    with pytest.raises(w.ErroWebAuthn, match="sign_count"):
        w.verificar_asserção(conn, CFG, b"c" * 32,
                             {"id": "AAAA", "rawId": "x",
                              "type": "public-key", "response": {}}, now)


def test_sign_count_avancando_e_persistido(conn, now, monkeypatch):
    conn.execute(
        "INSERT INTO credentials (credential_id, public_key, sign_count,"
        " created_at) VALUES ('AAAA', X'00', 10, ?)", (now,))

    class FakeVerificacao:
        new_sign_count = 11

    monkeypatch.setattr(w, "_verificar_com_lib", lambda *a, **k: FakeVerificacao())
    assert w.verificar_asserção(conn, CFG, b"c" * 32,
                                {"id": "AAAA", "rawId": "x",
                                 "type": "public-key", "response": {}},
                                now) == "AAAA"
    linha = conn.execute("SELECT sign_count, last_used_at FROM credentials"
                         " WHERE credential_id='AAAA'").fetchone()
    assert linha["sign_count"] == 11
    assert linha["last_used_at"] == now


def test_sign_count_zero_e_aceito_repetidamente(conn, now, monkeypatch):
    """Muitas passkeys de plataforma sempre reportam 0; rejeitar 0->0
    quebraria autenticadores legitimos."""
    conn.execute(
        "INSERT INTO credentials (credential_id, public_key, sign_count,"
        " created_at) VALUES ('AAAA', X'00', 0, ?)", (now,))

    class FakeVerificacao:
        new_sign_count = 0

    monkeypatch.setattr(w, "_verificar_com_lib", lambda *a, **k: FakeVerificacao())
    assert w.verificar_asserção(conn, CFG, b"c" * 32,
                                {"id": "AAAA", "rawId": "x",
                                 "type": "public-key", "response": {}},
                                now) == "AAAA"


# Os testes acima trocam _verificar_com_lib por um duble, entao nenhum deles
# provaria que a exigencia de user verification chega de fato a biblioteca.
# Os dois abaixo cobrem justamente essa passagem.

def test_assercao_exige_user_verification_na_biblioteca(monkeypatch):
    capturado = {}

    def falso_verify(**kwargs):
        capturado.update(kwargs)

    monkeypatch.setattr(w.wa, "verify_authentication_response", falso_verify)
    w._verificar_com_lib(CFG, b"c" * 32,
                         {"id": "AAAA", "rawId": "x",
                          "type": "public-key", "response": {}}, b"\x00", 0)
    assert capturado["require_user_verification"] is True


def test_registro_exige_user_verification_na_biblioteca(conn, now, monkeypatch):
    capturado = {}

    class FakeRegistro:
        credential_id = b"\x00\x00\x00"  # base64url -> "AAAA"
        credential_public_key = b"\x01"
        sign_count = 0
        aaguid = "00000000-0000-0000-0000-000000000000"

    def falso_verify(**kwargs):
        capturado.update(kwargs)
        return FakeRegistro()

    monkeypatch.setattr(w.wa, "verify_registration_response", falso_verify)
    assert w.verificar_registro(conn, CFG, b"c" * 32,
                                {"id": "AAAA", "rawId": "x",
                                 "type": "public-key", "response": {}},
                                "chave-1", now) == "AAAA"
    assert capturado["require_user_verification"] is True


def test_registro_repetido_vira_ErroWebAuthn(conn, now, monkeypatch):
    """PK colidindo nao pode vazar sqlite3.IntegrityError cru: o contrato do
    modulo e que toda falha sai como ErroWebAuthn."""
    class FakeRegistro:
        credential_id = b"\x00\x00\x00"
        credential_public_key = b"\x01"
        sign_count = 0
        aaguid = "00000000-0000-0000-0000-000000000000"

    monkeypatch.setattr(w.wa, "verify_registration_response",
                        lambda **k: FakeRegistro())
    resposta = {"id": "AAAA", "rawId": "x",
                "type": "public-key", "response": {}}
    w.verificar_registro(conn, CFG, b"c" * 32, resposta, "chave-1", now)
    with pytest.raises(w.ErroWebAuthn, match="ja registrada"):
        w.verificar_registro(conn, CFG, b"c" * 32, resposta, "chave-1", now)
