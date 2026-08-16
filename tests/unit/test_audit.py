import pytest
from src.authsvc import audit, store


@pytest.fixture
def conn(tmp_path):
    return store.abrir(str(tmp_path / "t.db"))


def test_handle_completo_nunca_e_gravado(conn, now):
    handle = "vh_" + "S" * 40
    audit.registrar(conn, now, "TOOL_ALLOWED", "ok", handle=handle)
    texto = str(conn.execute("SELECT * FROM audit_log").fetchone()[:])
    assert handle not in texto


def test_prefixo_tem_8_caracteres():
    assert len(audit.prefixo("vh_abcdefghijklmno")) == 8


def test_prefixo_de_none_e_none():
    assert audit.prefixo(None) is None


def test_argumentos_viram_digest_hex_e_nao_texto(conn, now):
    audit.registrar(conn, now, "CONFIRM_OK", "ok", args_digest=b"\xab" * 32)
    linha = conn.execute("SELECT args_digest_hex FROM audit_log").fetchone()
    assert linha["args_digest_hex"] == "ab" * 32


def test_registra_campos_basicos(conn, now):
    audit.registrar(conn, now, "AUTH_SUCCESS", "ok",
                    tool="obsidian_search", nivel=1, cred_id="AAAA")
    r = conn.execute("SELECT * FROM audit_log").fetchone()
    assert (r["event"], r["outcome"], r["tool_name"], r["level"],
            r["cred_id"]) == ("AUTH_SUCCESS", "ok", "obsidian_search", 1, "AAAA")


def test_log_e_append_only_na_pratica(conn, now):
    for i in range(3):
        audit.registrar(conn, now + i, "X", "ok")
    ids = [r["id"] for r in conn.execute("SELECT id FROM audit_log ORDER BY id")]
    assert ids == [1, 2, 3]
