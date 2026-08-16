import subprocess
import pathlib
import yaml

RAIZ = pathlib.Path(__file__).resolve().parents[2]


def _config() -> dict:
    r = subprocess.run(
        ["docker", "compose", "-f", "docker/docker-compose.yml", "config"],
        cwd=RAIZ, capture_output=True, text=True, check=True)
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
