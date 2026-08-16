"""Verificacao mecanica do scripts/probe_gateway.py.

Nao prova nada sobre o comportamento do Claude.ai real (isso e o Step 2/3/4
do brief da Task 1, manual, ver docs/superpowers/notes/2026-08-16-sondagem-cliente-mcp.md).
Aqui so provamos que o proxy de sondagem funciona: sobe via HTTP de verdade,
aceita a chamada da tool `probe_echo` por um cliente MCP real e grava o log
com os campos esperados.

Roda o script como subprocesso (via sys.executable, sem passar por `uv run`
-- na pratica, `uv run` deixa processo orfao no Windows quando o pai e morto
por terminate(), porque o wrapper uv.exe nao repassa o sinal para o filho
python.exe). O venv de teste ja tem fastmcp instalado, entao chamar o
interpretador direto e equivalente e mais robusto.
"""
import asyncio
import json
import os
import socket
import subprocess
import sys
import time
from pathlib import Path

import pytest
from fastmcp import Client
from fastmcp.client.transports import StreamableHttpTransport

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT = REPO_ROOT / "scripts" / "probe_gateway.py"


def _porta_livre() -> int:
    """Pede uma porta livre ao SO em vez de fixar uma -- evita colisao entre runs."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _espera_porta(host: str, port: int, timeout: float = 15.0) -> None:
    fim = time.monotonic() + timeout
    while time.monotonic() < fim:
        try:
            with socket.create_connection((host, port), timeout=0.5):
                return
        except OSError:
            time.sleep(0.2)
    raise TimeoutError(f"servidor de sondagem nao subiu em {host}:{port} em {timeout}s")


@pytest.fixture
def probe_server(tmp_path):
    """Sobe scripts/probe_gateway.py como processo real, com log isolado em tmp_path.

    cwd=tmp_path faz o caminho relativo "logs/probe.jsonl" do script cair
    dentro do diretorio temporario do teste, sem sujar o repo.
    """
    porta = _porta_livre()
    log_path = tmp_path / "logs" / "probe.jsonl"
    env = {**os.environ, "PROBE_PORT": str(porta)}
    processo = subprocess.Popen(
        [sys.executable, str(SCRIPT)],
        cwd=str(tmp_path),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    try:
        _espera_porta("127.0.0.1", porta)
        yield porta, log_path
    finally:
        processo.terminate()
        try:
            processo.wait(timeout=5)
        except subprocess.TimeoutExpired:
            processo.kill()
            processo.wait(timeout=5)


async def _chama_probe_echo(porta: int) -> str:
    """Cliente MCP real (fastmcp.Client) chamando probe_echo por HTTP.

    O Mcp-Session-Id nao e escolhido pelo cliente -- e o servidor quem
    atribui no handshake e o transporte MCP quem o retransmite depois.
    """
    transport = StreamableHttpTransport(
        f"http://127.0.0.1:{porta}/mcp",
        headers={"User-Agent": "pytest-probe/1.0"},
    )
    async with Client(transport) as client:
        resultado = await asyncio.wait_for(
            client.call_tool("probe_echo", {"mensagem": "a", "_probe": "x"}),
            timeout=15,
        )
        return resultado.data


async def test_probe_echo_grava_log_com_campos_esperados(probe_server):
    porta, log_path = probe_server

    texto = await _chama_probe_echo(porta)
    assert "ok;" in texto

    linhas = log_path.read_text(encoding="utf-8").strip().splitlines()
    assert len(linhas) == 1
    registro = json.loads(linhas[0])

    assert set(registro.keys()) == {"mcp_session_id", "user_agent", "probe_recebido", "mensagem"}
    assert registro["probe_recebido"] == "x"
    assert registro["mensagem"] == "a"
    assert registro["user_agent"] == "pytest-probe/1.0"

    # CAVEAT descoberto aqui, nao no README de ninguem: get_http_headers()
    # (fastmcp>=3.4) exclui "mcp-session-id" por padrao da lista retornada,
    # mesmo quando o header existe de fato na requisicao HTTP (confirmado
    # via curl bruto contra o mesmo endpoint: o servidor manda o header
    # "mcp-session-id" na resposta do initialize). Ou seja, o campo
    # mcp_session_id do probe.jsonl sera SEMPRE None com o script como esta
    # -- isso e um artefato da biblioteca, nao um dado sobre o cliente real.
    # Ver Decisao (provisoria) em docs/.../2026-08-16-sondagem-cliente-mcp.md.
    assert registro["mcp_session_id"] is None


async def test_probe_echo_grava_uma_linha_por_chamada(probe_server):
    """Confirma que o log e append-only (uma linha por chamada, nao sobrescreve)."""
    porta, log_path = probe_server

    await _chama_probe_echo(porta)
    await _chama_probe_echo(porta)

    linhas = log_path.read_text(encoding="utf-8").strip().splitlines()
    assert len(linhas) == 2
    for linha in linhas:
        registro = json.loads(linha)
        assert registro["probe_recebido"] == "x"
