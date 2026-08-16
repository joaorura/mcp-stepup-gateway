// Amarra o botao da tela de confirmacao ao ceremonial de asserção WebAuthn.
// O texto que o humano decide a partir dele (tool + args) ja esta renderizado
// no HTML pelo servidor -- este arquivo so cuida do WebAuthn, nunca toca no
// conteudo da decisao.
(function () {
  const script = document.currentScript;
  const cid = script.dataset.challenge;
  const csrf = script.dataset.csrf;
  const botao = document.getElementById("ir");
  const status = document.getElementById("status");

  botao.addEventListener("click", async () => {
    botao.disabled = true;
    status.textContent = "Aguardando a passkey...";
    try {
      const r1 = await fetch("/confirm/options?c=" + encodeURIComponent(cid));
      if (!r1.ok) throw new Error("nao foi possivel preparar a verificacao");
      const opcoes = await r1.json();

      const cred = await navigator.credentials.get({
        publicKey: opcoesParaCredentialRequest(opcoes),
      });

      const r2 = await fetch("/confirm/verify", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          challenge_id: cid,
          csrf: csrf,
          assertion: credentialParaJSON(cred),
        }),
      });
      if (!r2.ok) throw new Error("verificacao recusada");

      status.textContent = "Autorizado. Pode voltar para a conversa.";
    } catch (e) {
      status.textContent = "Falhou: " + e.message;
      botao.disabled = false;
    }
  });
})();
