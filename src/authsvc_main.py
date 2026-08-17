"""Sobe o auth-service (FastAPI + SQLite + WebAuthn) via uvicorn.

Todo o "fail loud" de configuracao ja vive em AppConfig.do_ambiente() (env
obrigatorio ausente) e no __post_init__ de AppConfig (DIGEST_KEY curta) --
ver src/authsvc/config.py. Este arquivo NAO duplica essas checagens; so
deixa o processo morrer com a mensagem que `do_ambiente()`/`AppConfig` ja
produzem, o que e o comportamento certo: uma segunda camada de validacao
diferente aqui so criaria dois lugares para a mesma regra divergir.
"""
import os

import uvicorn
from dotenv import load_dotenv

from src.authsvc.api import criar_app
from src.authsvc.config import AppConfig

load_dotenv()


def build():
    cfg = AppConfig.do_ambiente()
    return criar_app(cfg)


if __name__ == "__main__":
    app = build()
    host = os.environ.get("AUTH_HOST", "127.0.0.1")
    port = int(os.environ.get("AUTH_PORT", "9000"))
    uvicorn.run(app, host=host, port=port)
