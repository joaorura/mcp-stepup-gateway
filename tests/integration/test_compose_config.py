import subprocess
import pathlib
import yaml

import pytest

RAIZ = pathlib.Path(__file__).resolve().parents[2]


def _config() -> dict:
    r = subprocess.run(
        ["docker", "compose", "-f", "docker/docker-compose.yml", "config"],
        cwd=RAIZ, capture_output=True, text=True, check=True)
    return yaml.safe_load(r.stdout)


def _config_com_args(*extra: str) -> dict:
    r = subprocess.run(
        ["docker", "compose", *extra, "-f", "docker/docker-compose.yml", "config"],
        cwd=RAIZ, capture_output=True, text=True, check=True)
    return yaml.safe_load(r.stdout)


@pytest.fixture
def env_raiz_de_verdade():
    """Escreve um `.env` real na raiz do repo (com valores identificaveis
    para BACKEND_BEARER_TOKEN/OBSIDIAN_VAULT_PATH), roda o teste, e restaura
    o estado anterior -- nunca deixa um `.env` orfao no repo, e nao pisa num
    `.env` real que porventura exista localmente."""
    caminho = RAIZ / ".env"
    original = caminho.read_text(encoding="utf-8") if caminho.exists() else None
    caminho.write_text(
        "GOOGLE_CLIENT_ID=x\n"
        "GOOGLE_CLIENT_SECRET=x\n"
        "PUBLIC_BASE_URL=https://example.com\n"
        "ALLOWED_EMAILS=a@b.com\n"
        "WEBAUTHN_RP_ID=example.com\n"
        "PUBLIC_ORIGIN=https://example.com\n"
        "GATEWAY_KEY=x\n"
        "DIGEST_KEY=" + "00" * 32 + "\n"
        "BACKEND_URL=http://backend:3000/mcp\n"
        "BACKEND_BEARER_TOKEN=teste_bearer_de_verdade\n"
        "OBSIDIAN_VAULT_PATH=/caminho/real/do/vault\n",
        encoding="utf-8")
    try:
        yield caminho
    finally:
        if original is None:
            caminho.unlink(missing_ok=True)
        else:
            caminho.write_text(original, encoding="utf-8")


def test_compose_e_valido():
    assert "services" in _config()


def test_tres_servicos_esperados():
    assert {"gateway", "auth-service", "backend"} <= set(_config()["services"])


def test_nenhuma_porta_publicada_em_todas_as_interfaces():
    """Publicar em 0.0.0.0 exporia o gateway para a rede local inteira."""
    for nome, svc in _config()["services"].items():
        for p in svc.get("ports") or []:
            alvo = p["published"] if isinstance(p, dict) else str(p)
            assert str(alvo).startswith("127.0.0.1") or \
                   (p.get("host_ip") == "127.0.0.1"), f"{nome} publica em {p}"


def test_backend_nao_publica_porta():
    assert not _config()["services"]["backend"].get("ports")


def test_auth_service_tem_volume_persistente():
    vols = _config()["services"]["auth-service"].get("volumes") or []
    assert any("/data" in str(v) for v in vols)


def test_vault_montado_como_volume():
    vols = _config()["services"]["backend"].get("volumes") or []
    assert any("/vault" in str(v) for v in vols)


# --------------------------------------------------------------------------
# Finding C1 do review da Task 17: `${VAR}` neste compose resolve relativo
# ao diretorio do PROPRIO arquivo (docker/), nao da raiz do repo onde
# .env.example manda criar o `.env`. Sem `--env-file .env` (a invocacao
# documentada no `Uso:` do compose e no .env.example), OBSIDIAN_VAULT_PATH
# cai num fallback silencioso -- SEM ERRO NENHUM -- montando um diretorio
# vazio em vez do vault real. Estes dois testes prova(ra)m tanto a invocacao
# correta quanto o motivo dela ser obrigatoria.
# --------------------------------------------------------------------------

def test_env_file_da_raiz_resolve_backend_de_verdade(env_raiz_de_verdade):
    """A invocacao DOCUMENTADA (--env-file .env, a partir da raiz do repo)
    precisa resolver BACKEND_BEARER_TOKEN e o caminho real do vault -- nao
    o fallback vazio/default."""
    cfg = _config_com_args("--env-file", ".env")
    backend = cfg["services"]["backend"]

    assert backend["environment"]["BACKEND_BEARER_TOKEN"] == "teste_bearer_de_verdade"

    vols = backend.get("volumes") or []
    fontes = [v.get("source") if isinstance(v, dict) else str(v) for v in vols]
    assert any("/caminho/real/do/vault" in (f or "") for f in fontes), (
        f"esperava o vault real montado, achei {fontes}")


def test_sem_env_file_flag_vault_NAO_resolve_para_o_caminho_real(env_raiz_de_verdade):
    """Documenta o proprio bug do Finding C1: SEM `--env-file .env`, mesmo
    com um `.env` real e correto na raiz do repo, `docker compose config`
    nao falha -- so monta o caminho ERRADO (fallback `./vault`), o que e
    exatamente o perigo (silencioso, sem stack trace, sem log). Este teste
    existe para travar caso alguem "simplifique" a documentacao de volta
    para `docker compose -f docker/docker-compose.yml up` sem perceber que
    isso reintroduz o bug.

    BACKEND_BEARER_TOKEN, em contraste, resolve corretamente mesmo aqui --
    ele vem via `env_file` do proprio servico `backend` (relativo ao
    arquivo compose, nao afetado por --env-file/cwd), nao mais por
    interpolacao `${VAR}` -- ver comentario em docker-compose.yml."""
    cfg = _config()  # sem --env-file, de proposito
    backend = cfg["services"]["backend"]

    assert backend["environment"]["BACKEND_BEARER_TOKEN"] == "teste_bearer_de_verdade"

    vols = backend.get("volumes") or []
    fontes = [v.get("source") if isinstance(v, dict) else str(v) for v in vols]
    assert not any("/caminho/real/do/vault" in (f or "") for f in fontes)
