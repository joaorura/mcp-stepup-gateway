"""Monta e sobe o gateway MCP: proxy FastMCP na frente do backend protegido.

Camadas, na ordem em que uma chamada as atravessa:

    cliente MCP -> GoogleProvider (autentica)
                -> AllowlistMiddleware (autoriza a IDENTIDADE)
                -> StepUpMiddleware (autoriza a OPERACAO, via auth-service)
                -> backend (enquire-mcp / vault)

Reaproveita o padrao de mcp-oauth-gateway/src/gateway.py (OAuth Google +
allowlist), acrescentando o StepUpMiddleware e as tools L0 deste projeto
(src/stepup/tools.py). Este e o PRIMEIRO lugar onde tudo isso e ligado a um
servidor de verdade -- ate aqui, cada peca so foi testada isolada ou contra
um FastMCP descartavel de teste.

Fail loud: toda variavel de ambiente obrigatoria ausente derruba o processo
no boot, com uma mensagem que diz exatamente o que falta. O mesmo principio
de src/authsvc/config.py -- nunca um default silencioso para algo que, errado,
vira um buraco de seguranca (ex.: ALLOWED_EMAILS vazio nao pode significar
"todo mundo passa").
"""
import asyncio
import logging
import logging.handlers
import os
import time

from dotenv import load_dotenv
from fastmcp import Client
from fastmcp.client.transports import ClientTransport, StreamableHttpTransport
from fastmcp.server import create_proxy
from fastmcp.server.auth.providers.google import GoogleProvider
from fastmcp.server.dependencies import get_access_token, get_http_headers
from fastmcp.server.middleware import Middleware, MiddlewareContext

from src.stepup import tools
from src.stepup.client import AuthClient
from src.stepup.middleware import StepUpMiddleware
from src.stepup.policy import carregar

load_dotenv()

# Variaveis sem as quais o gateway nao pode operar com seguranca. Nenhuma
# tem default silencioso -- ver docstring do modulo.
#
# BACKEND_BEARER_TOKEN esta aqui de proposito (achado do review da Task 17):
# sem ele o gateway falava com o backend SEM Authorization nenhum, silencioso
# -- nem o enquire-mcp reclamava na hora do proxy tentar a chamada, so mais
# tarde, de um jeito dificil de ligar a causa raiz. Se o seu backend de fato
# nao exige bearer, comente esta linha -- mas isso e a excecao, nao a regra.
_OBRIGATORIAS = (
    "GOOGLE_CLIENT_ID", "GOOGLE_CLIENT_SECRET", "PUBLIC_BASE_URL",
    "AUTH_SERVICE_URL", "POLICY_PATH", "GATEWAY_KEY",
    "BACKEND_URL", "BACKEND_BEARER_TOKEN", "ALLOWED_EMAILS",
)


def _checar_ambiente() -> None:
    faltando = [v for v in _OBRIGATORIAS if not os.environ.get(v)]
    if faltando:
        raise ValueError(
            "variaveis obrigatorias ausentes: " + ", ".join(faltando))


# ---------------------------------------------------------------------------
# Allowlist: quem, entre os autenticados pelo Google, pode usar o gateway.
#
# O GoogleProvider autentica QUALQUER conta Google que complete o
# consentimento -- sozinho ele nao restringe nada. Esta e a barreira real,
# inline aqui (nao em modulo proprio) porque este projeto, ao contrario do
# mcp-oauth-gateway, nao tem um allowlist.py separado nas tasks anteriores;
# a logica e pequena o bastante para nao justificar um arquivo a mais.
# ---------------------------------------------------------------------------

def _allowed_emails() -> frozenset[str]:
    """Le ALLOWED_EMAILS a cada chamada (nao cacheia no import) -- mesma
    razao do allowlist.py do mcp-oauth-gateway: torna o comportamento
    testavel e imediato a uma allowlist mal configurada."""
    raw = os.environ.get("ALLOWED_EMAILS", "")
    return frozenset(e.strip().lower() for e in raw.split(",") if e.strip())


def _extrair_claim(claims: dict | None, campo: str) -> str | None:
    """Le `campo` dos claims, direto ou aninhado em upstream_claims.

    O GoogleProvider e um OAuthProxy: o token que chega aqui pode ter os
    dados de identidade em claims[campo] (verificacao direta do token
    Google) ou aninhados em claims["upstream_claims"][campo] (token FastMCP
    com claims embutidos). Mesma logica para "email" (allowlist) e "sub"
    (oauth_subject do StepUpMiddleware) -- ver mcp-oauth-gateway/src/allowlist.py.
    """
    if not isinstance(claims, dict):
        return None
    fonte = claims
    if campo not in fonte:
        aninhado = claims.get("upstream_claims")
        if isinstance(aninhado, dict):
            fonte = aninhado
    valor = fonte.get(campo)
    return valor if isinstance(valor, str) else None


def _identidade_atual() -> tuple[str | None, bool]:
    """(email, email_verificado) da conexao autenticada atual, ou (None, False)."""
    token = get_access_token()
    claims = getattr(token, "claims", None) if token else None
    email = _extrair_claim(claims, "email")
    if not isinstance(claims, dict):
        return email, False
    fonte = claims if "email" in claims else (claims.get("upstream_claims") or {})
    bruto = fonte.get("email_verified") if isinstance(fonte, dict) else None
    verificado = bruto is True or (
        isinstance(bruto, str) and bruto.strip().lower() == "true")
    return email, verificado


def _log_access(logger: logging.Logger, *, method: str, email: str | None,
                allowed: bool, latency_s: float | None = None,
                error: str | None = None) -> None:
    """Uma linha de audit trail por requisicao -- permitida OU negada.

    Espelha mcp-oauth-gateway/src/audit.py::log_access. RF-7 da spec pede
    "quem acessou o que, quando" -- um log que so registra negacoes nao e
    audit trail nenhum, e uma lista de incidentes; nunca saberia dizer o que
    uma identidade permitida de fato fez (achado do review da Task 17).
    """
    quem = email or "desconhecido"
    if error:
        logger.warning("method=%s quem=%s permitido=%s erro=%s",
                       method, quem, allowed, error)
    elif not allowed:
        logger.warning("method=%s quem=%s permitido=%s negado", method, quem, allowed)
    else:
        sufixo = f" latencia={latency_s:.3f}s" if latency_s is not None else ""
        logger.info("method=%s quem=%s permitido=%s%s", method, quem, allowed, sufixo)


class AllowlistMiddleware(Middleware):
    """Barra qualquer identidade Google fora de ALLOWED_EMAILS.

    Roda em `on_request`, nao so em `on_call_tool`: aplica a TODO metodo MCP
    (list_tools, list_resources, tools/call, etc.), nao so chamadas de tool
    -- do contrario um chamador nao autorizado ainda enumeraria o schema
    inteiro do vault antes de ser barrado na primeira chamada real.
    """

    def __init__(self, logger: logging.Logger) -> None:
        self._log = logger

    async def on_request(self, context: MiddlewareContext, call_next):
        method = getattr(context, "method", "?") or "?"
        email, verificado = _identidade_atual()
        permitido = bool(
            verificado and email and email.strip().lower() in _allowed_emails())

        if not permitido:
            _log_access(self._log, method=method, email=email, allowed=False)
            raise PermissionError("Identidade nao autorizada para este gateway")

        inicio = time.monotonic()
        try:
            resultado = await call_next(context)
        except Exception as e:
            _log_access(self._log, method=method, email=email, allowed=True,
                        error=f"{type(e).__name__}: {e}")
            raise
        _log_access(self._log, method=method, email=email, allowed=True,
                    latency_s=time.monotonic() - inicio)
        return resultado


def _build_audit_logger(log_dir: str) -> logging.Logger:
    """Logger de acesso com rotacao por tamanho -- mesmo padrao de
    mcp-oauth-gateway/src/audit.py. So e-mail, method e veredito, nunca
    segredo (nenhum argumento de tool, nenhum token, nenhum handle)."""
    os.makedirs(log_dir, exist_ok=True)
    logger = logging.getLogger("gateway.allowlist")
    logger.setLevel(logging.INFO)
    logger.propagate = False
    if not logger.handlers:
        handler = logging.handlers.RotatingFileHandler(
            os.path.join(log_dir, "access.log"),
            maxBytes=5 * 1024 * 1024, backupCount=3, encoding="utf-8")
        handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
        logger.addHandler(handler)
    return logger


async def _buscar_instructions_do_backend(transport: ClientTransport) -> str | None:
    """Pergunta ao backend suas proprias `instructions` (campo nativo do MCP).

    `create_proxy` NAO propaga isso sozinho -- confirmado empiricamente: um
    proxy criado sem `instructions=` explicito reporta `instructions: None`
    mesmo quando o upstream declara instructions reais. Perder este canal
    importa aqui de um jeito que nao importaria num proxy generico: o
    modelo de seguranca inteiro depende de instruir o agente a NUNCA
    coletar credencial no chat (ver src/stepup/tools.py), e essa instrucao
    tipicamente mora exatamente neste campo. Mesmo padrao de
    mcp-oauth-gateway/src/backend.py::fetch_backend_instructions.

    Retorna None em qualquer falha (backend fora do ar no boot, timeout) --
    espiar as instructions do backend e um extra, nunca deve impedir o
    gateway de subir.
    """
    try:
        async with Client(transport) as c:
            return c.initialize_result.instructions
    except Exception:
        return None


def _combinar_instructions(gateway_texto: str | None,
                           backend_texto: str | None) -> str | None:
    """Junta as instructions do gateway com as do backend, sem perder nenhuma.

    Gateway primeiro: tipicamente trata de QUEM pode usar o servidor e como
    se comportar com credenciais, uma preocupacao anterior a COMO usar as
    tools (do backend). Mesmo padrao de mcp-oauth-gateway/src/backend.py::combine_instructions.
    """
    partes = [t for t in (gateway_texto, backend_texto) if t]
    if not partes:
        return None
    return "\n\n---\n\n".join(partes)


def contexto() -> dict:
    """`ctx` que StepUpMiddleware e as tools L0 usam para falar com o
    auth-service: `oauth_subject` (vincula sessao/challenge a identidade
    Google) e `mcp_session_id` (binding de transporte, best-effort -- ver
    spec, secao sobre estabilidade do Mcp-Session-Id).

    get_http_headers(include={"mcp-session-id"}): sem o `include` esse
    campo sai sempre None -- get_http_headers exclui esse header por
    padrao (ver scripts/probe_gateway.py, que sondou exatamente isto).
    """
    token = get_access_token()
    claims = getattr(token, "claims", None) if token else None
    sub = _extrair_claim(claims, "sub")
    headers = get_http_headers(include={"mcp-session-id"}) or {}
    return {"oauth_subject": sub, "mcp_session_id": headers.get("mcp-session-id")}


def build():
    """Monta o servidor: OAuth Google + allowlist + StepUpMiddleware + tools L0.

    NAO passe `strict_input_validation=True` para `create_proxy`/`FastMCP`.
    O middleware injeta `required: ["_stepup_auth"]` no schema de toda tool
    protegida (ver src/stepup/schema.py); com validacao estrita ligada, o
    SDK rejeitaria a PRIMEIRA chamada handle-less antes do middleware sequer
    rodar, e o fluxo de unlock nunca comecaria (achado da revisao da Task
    15). O default da biblioteca ja e False -- este comentario existe para
    que ninguem "conserte" isso ligando a validacao estrita sem entender a
    consequencia.
    """
    _checar_ambiente()

    log_dir = os.environ.get("LOG_DIR", "./logs")
    audit_logger = _build_audit_logger(log_dir)

    auth = GoogleProvider(
        client_id=os.environ["GOOGLE_CLIENT_ID"],
        client_secret=os.environ["GOOGLE_CLIENT_SECRET"],
        base_url=os.environ["PUBLIC_BASE_URL"],
        required_scopes=[
            "openid",
            "https://www.googleapis.com/auth/userinfo.email",
        ],
    )

    bearer = os.environ.get("BACKEND_BEARER_TOKEN", "").strip()
    # Chave em minusculas de proposito -- ver mcp-oauth-gateway/src/upstream.py:
    # get_http_headers(include={"authorization"}) devolve minusculo, e uniao
    # de dicts nao normaliza caixa. Com "Authorization" maiusculo aqui, o
    # Authorization do CHAMADOR (o token que ele apresentou ao gateway)
    # sobreviveria junto com o nosso e seguiria para o backend.
    headers = {"authorization": f"Bearer {bearer}"} if bearer else {}
    backend = StreamableHttpTransport(url=os.environ["BACKEND_URL"], headers=headers)

    policy = carregar(os.environ["POLICY_PATH"])
    cliente = AuthClient(os.environ["AUTH_SERVICE_URL"], os.environ["GATEWAY_KEY"])

    # Busca as instructions REAIS do backend antes de montar o proxy -- ver
    # docstring de `_buscar_instructions_do_backend` sobre por que perder
    # este campo e um problema funcional, nao so cosmetico, neste projeto.
    backend_instructions = asyncio.run(_buscar_instructions_do_backend(backend))
    instructions = _combinar_instructions(
        os.environ.get("GATEWAY_INSTRUCTIONS") or None, backend_instructions)

    mcp = create_proxy(
        backend,
        name=os.environ.get("GATEWAY_NAME", "Vault Step-Up Gateway"),
        instructions=instructions,
        auth=auth,
        middleware=[
            AllowlistMiddleware(audit_logger),
            StepUpMiddleware(policy, cliente, contexto),
        ],
    )
    # As 3 tools L0 (auth_unlock/auth_check/auth_status) -- precisam existir
    # no MESMO servidor que o StepUpMiddleware protege, ou o bootstrap de
    # unlock nunca teria como comecar (ver rules de nivel 0 em
    # policies/policy.example.yaml).
    tools.registrar(mcp, cliente, policy.prefix, contexto)
    return mcp


if __name__ == "__main__":
    gateway = build()
    host = os.environ.get("GATEWAY_HOST", "127.0.0.1")
    port = int(os.environ.get("GATEWAY_PORT", "8000"))
    # Default e stateless_http=True -- o MESMO valor comprovado pelo
    # mcp-oauth-gateway, cujo README documenta um incidente real de clientes
    # reais disputando a negociacao de `Mcp-Session-Id` com o proxy em modo
    # stateful (loop 400 -> 200 sem completar o handshake).
    #
    # StepUpMiddleware PREFERIRIA `Mcp-Session-Id` estavel como binding de
    # transporte best-effort (ver docstring de `contexto()`), e
    # scripts/probe_gateway.py mostrou que so o modo stateful preserva esse
    # header entre chamadas -- mas isso so foi verificado LOCALMENTE, sem
    # cliente real. docs/superpowers/notes/2026-08-16-sondagem-cliente-mcp.md
    # registra essa decisao como "provisoria" e explicitamente NAO EXECUTADA
    # contra um cliente de verdade (Steps 2-4 da sondagem, deferidos ao
    # roteiro manual da Task 20). Inverter o default sem essa verificacao
    # trocaria um valor comprovado por um nao testado -- por isso o default
    # aqui e o modo seguro, e o modo stateful (o que o StepUpMiddleware
    # prefere) fica opt-in via GATEWAY_STATEFUL_HTTP=true, para ligar depois
    # que a Task 20 confirmar que sobrevive a um handshake real.
    stateful = os.environ.get("GATEWAY_STATEFUL_HTTP", "false").strip().lower() == "true"
    gateway.run(transport="http", host=host, port=port, stateless_http=not stateful)
