"""Registro e verificacao de passkeys (WebAuthn / FIDO2).

Toda a criptografia vem da biblioteca `webauthn` (py_webauthn). Este modulo
so orquestra: monta opcoes, chama a verificacao, e aplica as duas politicas
que sao NOSSAS e nao da biblioteca:

  1. user verification obrigatoria (biometria/PIN, nao so presenca);
  2. sign_count nunca regride -- indicio de autenticador clonado.

A funcao _verificar_com_lib e isolada para permitir substitui-la em teste
sem precisar forjar asserçoes criptograficamente validas.
"""
import json
from dataclasses import dataclass

import webauthn as wa
from webauthn.helpers import base64url_to_bytes, bytes_to_base64url
from webauthn.helpers.structs import (
    AuthenticatorSelectionCriteria,
    PublicKeyCredentialDescriptor,
    ResidentKeyRequirement,
    UserVerificationRequirement,
)


class ErroWebAuthn(Exception):
    """Qualquer falha de verificacao. A mensagem NAO vai para o usuario final."""


@dataclass(frozen=True)
class Config:
    rp_id: str
    rp_name: str
    origin: str


def opcoes_registro(cfg: Config, challenge: bytes,
                    cred_ids_existentes: list[str]) -> dict:
    opcoes = wa.generate_registration_options(
        rp_id=cfg.rp_id,
        rp_name=cfg.rp_name,
        user_name="dono",
        user_display_name="Dono do Vault",
        challenge=challenge,
        authenticator_selection=AuthenticatorSelectionCriteria(
            resident_key=ResidentKeyRequirement.PREFERRED,
            user_verification=UserVerificationRequirement.REQUIRED,
        ),
        exclude_credentials=[
            PublicKeyCredentialDescriptor(id=base64url_to_bytes(c))
            for c in cred_ids_existentes
        ],
    )
    return json.loads(wa.options_to_json(opcoes))


def opcoes_asserção(cfg: Config, challenge: bytes, cred_ids: list[str]) -> dict:
    opcoes = wa.generate_authentication_options(
        rp_id=cfg.rp_id,
        challenge=challenge,
        allow_credentials=[
            PublicKeyCredentialDescriptor(id=base64url_to_bytes(c))
            for c in cred_ids
        ],
        user_verification=UserVerificationRequirement.REQUIRED,
    )
    return json.loads(wa.options_to_json(opcoes))


def verificar_registro(conn, cfg: Config, challenge: bytes, resposta: dict,
                       nome: str, agora: int) -> str:
    try:
        v = wa.verify_registration_response(
            credential=resposta, expected_challenge=challenge,
            expected_origin=cfg.origin, expected_rp_id=cfg.rp_id,
            require_user_verification=True,
        )
    except Exception as e:
        # Mensagem generica: detalhe de falha cripto so vai para o log interno.
        raise ErroWebAuthn(f"registro invalido: {type(e).__name__}") from e

    cred_id = bytes_to_base64url(v.credential_id)
    conn.execute(
        "INSERT INTO credentials (credential_id, public_key, sign_count,"
        " aaguid, name, created_at) VALUES (?,?,?,?,?,?)",
        (cred_id, v.credential_public_key, v.sign_count,
         str(getattr(v, "aaguid", "")), nome, agora),
    )
    return cred_id


def _verificar_com_lib(cfg: Config, challenge: bytes, resposta: dict,
                       public_key: bytes, sign_count: int):
    """Ponto de substituicao em teste. Nao contem logica propria."""
    return wa.verify_authentication_response(
        credential=resposta, expected_challenge=challenge,
        expected_origin=cfg.origin, expected_rp_id=cfg.rp_id,
        credential_public_key=public_key, credential_current_sign_count=sign_count,
        require_user_verification=True,
    )


def verificar_asserção(conn, cfg: Config, challenge: bytes, resposta: dict,
                       agora: int) -> str:
    cred_id = resposta.get("id", "")
    linha = conn.execute(
        "SELECT public_key, sign_count FROM credentials WHERE credential_id=?",
        (cred_id,)).fetchone()
    if linha is None:
        raise ErroWebAuthn("credencial desconhecida")

    try:
        v = _verificar_com_lib(cfg, challenge, resposta,
                               linha["public_key"], linha["sign_count"])
    except ErroWebAuthn:
        raise
    except Exception as e:
        raise ErroWebAuthn(f"asserçao invalida: {type(e).__name__}") from e

    anterior = linha["sign_count"]
    novo = v.new_sign_count
    # 0 -> 0 e legitimo: passkeys de plataforma frequentemente nao contam.
    # Qualquer REGRESSAO, porem, indica clone do autenticador.
    if novo < anterior:
        raise ErroWebAuthn("sign_count regrediu (possivel clone)")

    conn.execute(
        "UPDATE credentials SET sign_count=?, last_used_at=?"
        " WHERE credential_id=?", (novo, agora, cred_id))
    return cred_id
