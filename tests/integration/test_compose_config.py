import os
import subprocess
import pathlib
import yaml

RAIZ = pathlib.Path(__file__).resolve().parents[2]

# Chaves cujo valor estes testes de resolucao controlam explicitamente.
# Nunca confiar no ambiente AMBIENTE do processo pytest para elas -- ver
# `_ambiente_isolado` abaixo.
_CHAVES_SENSIVEIS_AO_TESTE = ("BACKEND_BEARER_TOKEN", "OBSIDIAN_VAULT_PATH")


def _config() -> dict:
    r = subprocess.run(
        ["docker", "compose", "-f", "docker/docker-compose.yml", "config"],
        cwd=RAIZ, capture_output=True, text=True, check=True,
        env=_ambiente_isolado())
    return yaml.safe_load(r.stdout)


def _ambiente_isolado() -> dict:
    """Copia de os.environ SEM as chaves que estes testes controlam.

    `tests/integration/test_gateway_wiring.py` faz `import src.gateway_main`
    no nivel de modulo, e esse import chama `load_dotenv()` -- se um `.env`
    real existir na raiz do repo (o caso normal para quem de fato roda a
    suite depois de configurar o projeto), essa chamada carrega
    OBSIDIAN_VAULT_PATH/BACKEND_BEARER_TOKEN do desenvolvedor para
    `os.environ` do PROCESSO pytest inteiro, nao so daquele modulo. Docker
    Compose da precedencia ao ambiente do processo sobre `--env-file` na
    interpolacao `${VAR}` -- entao, sem esta limpeza, os testes abaixo
    comparariam contra o `.env` real do desenvolvedor (vazado via
    ambiente) em vez do `.env` de teste passado por `--env-file`,
    silenciosamente. Achado do review da Task 17."""
    env = os.environ.copy()
    for chave in _CHAVES_SENSIVEIS_AO_TESTE:
        env.pop(chave, None)
    return env


def _config_com_env_file(caminho_env: pathlib.Path) -> dict:
    r = subprocess.run(
        ["docker", "compose", "--env-file", str(caminho_env),
         "-f", "docker/docker-compose.yml", "config"],
        cwd=RAIZ, capture_output=True, text=True, check=True,
        env=_ambiente_isolado())
    return yaml.safe_load(r.stdout)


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
# (e, apos o Finding 2 da rodada seguinte, BACKEND_BEARER_TOKEN tambem --
# backend nao tem mais env_file, de proposito: ver docker-compose.yml)
# caem num fallback silencioso -- SEM ERRO NENHUM -- montando um diretorio
# vazio em vez do vault real. Estes dois testes prova(ra)m tanto a
# invocacao correta quanto o motivo dela ser obrigatoria.
#
# NUNCA tocam o `.env` real da raiz do repo (achado C1, rodada seguinte):
# o `.env` de teste vive inteiramente em `tmp_path`, passado via
# `--env-file <caminho absoluto>`. Isso e o que torna seguro rodar esta
# suite num checkout com um `.env` real de verdade -- o fixture antigo
# escrevia POR CIMA do `.env` real e so o restaurava num `finally`, que uma
# interrupcao (Ctrl-C, crash) deixaria destruido sem backup.
# --------------------------------------------------------------------------

BEARER_DE_TESTE = "teste_bearer_de_verdade"
VAULT_DE_TESTE = "/caminho/real/do/vault"


def _env_dummy(tmp_path: pathlib.Path) -> pathlib.Path:
    caminho = tmp_path / ".env"
    caminho.write_text(
        f"BACKEND_BEARER_TOKEN={BEARER_DE_TESTE}\n"
        f"OBSIDIAN_VAULT_PATH={VAULT_DE_TESTE}\n",
        encoding="utf-8")
    return caminho


def test_env_file_resolve_backend_de_verdade(tmp_path):
    """A invocacao DOCUMENTADA (--env-file .env, a partir da raiz do repo)
    precisa resolver BACKEND_BEARER_TOKEN e o caminho real do vault -- nao
    o fallback vazio/default."""
    cfg = _config_com_env_file(_env_dummy(tmp_path))
    backend = cfg["services"]["backend"]

    assert backend["environment"]["BACKEND_BEARER_TOKEN"] == BEARER_DE_TESTE

    vols = backend.get("volumes") or []
    fontes = [v.get("source") if isinstance(v, dict) else str(v) for v in vols]
    assert any(VAULT_DE_TESTE in (f or "") for f in fontes), (
        f"esperava o vault real montado, achei {fontes}")


def test_sem_env_file_flag_backend_NAO_resolve_valores_reais():
    """Documenta o proprio bug do Finding C1: SEM `--env-file`, `docker
    compose config` nao falha -- so resolve os valores ERRADOS (fallback
    vazio para o bearer, `./vault` para o volume), o que e exatamente o
    perigo (silencioso, sem stack trace, sem log). Este teste existe para
    travar caso alguem "simplifique" a documentacao de volta para
    `docker compose -f docker/docker-compose.yml up` sem perceber que isso
    reintroduz o bug.

    Nenhum `.env` de teste e criado aqui de proposito -- e o cenario
    "esqueci o --env-file", nao "--env-file apontando para o lugar
    errado". `_config()` ja roda com `_ambiente_isolado()`, entao mesmo
    que o AMBIENTE do processo pytest tenha um OBSIDIAN_VAULT_PATH/
    BACKEND_BEARER_TOKEN vazado de algum `.env` real (via
    test_gateway_wiring.py), esses dois valores especificos nao
    sobrevivem para mascarar o teste."""
    backend = _config()["services"]["backend"]

    assert backend["environment"].get("BACKEND_BEARER_TOKEN") != BEARER_DE_TESTE

    vols = backend.get("volumes") or []
    fontes = [v.get("source") if isinstance(v, dict) else str(v) for v in vols]
    assert not any(VAULT_DE_TESTE in (f or "") for f in fontes)
