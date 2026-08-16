"""Configuracao do auth-service, lida do ambiente.

Falha ALTO e CEDO: um RP ID ausente nao pode virar um default silencioso --
mudar o RP ID depois invalida todas as passkeys registradas.
"""
import os
from dataclasses import dataclass

# digest.calcular so rejeita chave curta no primeiro uso -- isto e, na
# primeira confirmacao real, possivelmente em producao. Validar aqui move a
# falha para o startup, onde e barulhenta e nao corrompe uma transacao real.
TAMANHO_MINIMO_DIGEST_KEY = 32


@dataclass(frozen=True)
class AppConfig:
    db: str
    rp_id: str
    rp_name: str
    origin: str
    gateway_key: str
    digest_key: bytes
    purge_on_start: bool = True

    def __post_init__(self) -> None:
        if len(self.digest_key) < TAMANHO_MINIMO_DIGEST_KEY:
            raise ValueError(
                "DIGEST_KEY curta demais: precisa de pelo menos "
                f"{TAMANHO_MINIMO_DIGEST_KEY} bytes ({TAMANHO_MINIMO_DIGEST_KEY * 2}"
                " hex chars) para o HMAC ser resistente a forca bruta")

    @staticmethod
    def do_ambiente() -> "AppConfig":
        obrigatorias = ("WEBAUTHN_RP_ID", "PUBLIC_ORIGIN",
                        "GATEWAY_KEY", "DIGEST_KEY")
        faltando = [v for v in obrigatorias if not os.environ.get(v)]
        if faltando:
            raise ValueError(
                "variaveis obrigatorias ausentes: " + ", ".join(faltando))
        return AppConfig(
            db=os.environ.get("AUTH_DB", "/data/auth.db"),
            rp_id=os.environ["WEBAUTHN_RP_ID"],
            rp_name=os.environ.get("WEBAUTHN_RP_NAME", "Vault"),
            origin=os.environ["PUBLIC_ORIGIN"],
            gateway_key=os.environ["GATEWAY_KEY"],
            digest_key=bytes.fromhex(os.environ["DIGEST_KEY"]),
            purge_on_start=os.environ.get(
                "SESSION_PURGE_ON_START", "true").lower() == "true",
        )
