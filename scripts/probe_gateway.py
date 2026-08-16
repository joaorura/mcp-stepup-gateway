# scripts/probe_gateway.py
"""Sonda o que o cliente MCP real (Claude.ai remoto) manda pro gateway.

Nao e codigo de producao: sobe um proxy FastMCP descartavel que registra
os headers de cada requisicao e expoe uma tool com um parametro `_probe`
para descobrir se o cliente aceita propriedades com underscore no schema.
"""
import json, os, pathlib
from fastmcp import FastMCP
from fastmcp.server.dependencies import get_http_headers

LOG = pathlib.Path("logs/probe.jsonl")
mcp = FastMCP("probe")


@mcp.tool
def probe_echo(mensagem: str, _probe: str = "") -> str:
    """Ferramenta de sondagem. Registra headers e o valor de _probe."""
    headers = dict(get_http_headers(include={"mcp-session-id"}) or {})
    registro = {
        "mcp_session_id": headers.get("mcp-session-id"),
        "user_agent": headers.get("user-agent"),
        "probe_recebido": _probe,
        "mensagem": mensagem,
    }
    LOG.parent.mkdir(exist_ok=True)
    with LOG.open("a", encoding="utf-8") as f:
        f.write(json.dumps(registro, ensure_ascii=False) + "\n")
    return f"ok; session_id={'presente' if registro['mcp_session_id'] else 'AUSENTE'}"


if __name__ == "__main__":
    mcp.run(transport="http", host="0.0.0.0",
            port=int(os.environ.get("PROBE_PORT", "8010")),
            stateless_http=False)  # stateful de proposito: queremos ver o session id
