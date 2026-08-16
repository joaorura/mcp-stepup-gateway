// Amarra o botao da tela de unlock ao ceremonial de asserção WebAuthn.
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
      const r1 = await fetch("/unlock/options?c=" + encodeURIComponent(cid));
      if (!r1.ok) throw new Error("nao foi possivel preparar a verificacao");
      const opcoes = await r1.json();

      const cred = await navigator.credentials.get({
        publicKey: opcoesParaCredentialRequest(opcoes),
      });

      const r2 = await fetch("/unlock/verify", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          challenge_id: cid,
          csrf: csrf,
          assertion: credentialParaJSON(cred),
        }),
      });
      if (!r2.ok) throw new Error("verificacao recusada");

      status.textContent = "Aprovado. Pode voltar para a conversa.";
    } catch (e) {
      status.textContent = "Falhou: " + e.message;
      botao.disabled = false;
    }
  });
})();
