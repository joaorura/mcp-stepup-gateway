import pathlib
import subprocess

RAIZ = pathlib.Path(__file__).resolve().parents[2]
SCRIPTS = RAIZ / "scripts"


def _sintaxe_ok(p: pathlib.Path) -> bool:
    r = subprocess.run(
        ["pwsh", "-NoProfile", "-Command",
         "$e=$null;[void][System.Management.Automation.Language.Parser]::"
         f"ParseFile('{p.as_posix()}',[ref]$null,[ref]$e);"
         "if($e.Count){exit 1}else{exit 0}"],
        capture_output=True)
    return r.returncode == 0


def test_scripts_existem():
    for n in ("start-stack.ps1", "install-scheduled-task.ps1",
              "uninstall-scheduled-task.ps1"):
        assert (SCRIPTS / n).exists()


def test_sintaxe_powershell_valida():
    for p in SCRIPTS.glob("*.ps1"):
        assert _sintaxe_ok(p), f"sintaxe invalida em {p.name}"


def test_start_espera_o_healthcheck():
    """Subir e sair sem esperar deixa o tunel apontando para um servico morto."""
    t = (SCRIPTS / "start-stack.ps1").read_text(encoding="utf-8")
    assert "healthz" in t


def test_install_usa_gatilho_de_logon():
    t = (SCRIPTS / "install-scheduled-task.ps1").read_text(encoding="utf-8")
    assert "New-ScheduledTaskTrigger" in t and "AtLogOn" in t


def test_nenhum_segredo_hardcoded_nos_scripts():
    for p in SCRIPTS.glob("*.ps1"):
        t = p.read_text(encoding="utf-8").lower()
        for proibido in ("client_secret", "bearer_token=", "digest_key="):
            assert proibido not in t, f"{p.name} contem {proibido}"
