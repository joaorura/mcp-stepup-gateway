// Conversao base64url <-> ArrayBuffer para as APIs nativas de WebAuthn do
// navegador. Vive em arquivo proprio (nao inline) porque a CSP deste site
// nao permite script-src 'unsafe-inline' -- e essa restricao que impede um
// argumento de tool injetado de virar codigo executavel na tela de
// confirmacao (ver src/authsvc/web.py).

function base64urlParaBuffer(b64url) {
  const pad = "=".repeat((4 - (b64url.length % 4)) % 4);
  const base64 = (b64url + pad).replace(/-/g, "+").replace(/_/g, "/");
  const bin = atob(base64);
  const buf = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) buf[i] = bin.charCodeAt(i);
  return buf.buffer;
}

function bufferParaBase64url(buf) {
  const bytes = new Uint8Array(buf);
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

// Opcoes vindas do servidor (JSON) tem challenge/ids em base64url; a API do
// navegador exige ArrayBuffer cru.
function opcoesParaCredentialCreation(opcoes) {
  return Object.assign({}, opcoes, {
    challenge: base64urlParaBuffer(opcoes.challenge),
    user: Object.assign({}, opcoes.user, {
      id: base64urlParaBuffer(opcoes.user.id),
    }),
    excludeCredentials: (opcoes.excludeCredentials || []).map((c) =>
      Object.assign({}, c, { id: base64urlParaBuffer(c.id) })),
  });
}

function opcoesParaCredentialRequest(opcoes) {
  return Object.assign({}, opcoes, {
    challenge: base64urlParaBuffer(opcoes.challenge),
    allowCredentials: (opcoes.allowCredentials || []).map((c) =>
      Object.assign({}, c, { id: base64urlParaBuffer(c.id) })),
  });
}

// A credencial que volta de navigator.credentials.* tem ArrayBuffers; o
// servidor (py_webauthn) espera tudo em base64url dentro de um dict simples.
function credentialParaJSON(cred) {
  const r = cred.response;
  const base = {
    id: cred.id,
    rawId: bufferParaBase64url(cred.rawId),
    type: cred.type,
  };
  if (r.attestationObject) {
    base.response = {
      clientDataJSON: bufferParaBase64url(r.clientDataJSON),
      attestationObject: bufferParaBase64url(r.attestationObject),
    };
  } else {
    base.response = {
      clientDataJSON: bufferParaBase64url(r.clientDataJSON),
      authenticatorData: bufferParaBase64url(r.authenticatorData),
      signature: bufferParaBase64url(r.signature),
      userHandle: r.userHandle ? bufferParaBase64url(r.userHandle) : null,
    };
  }
  return base;
}
