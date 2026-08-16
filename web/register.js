// Amarra o botao da tela de registro ao ceremonial de criacao WebAuthn.
(function () {
  const script = document.currentScript;
  const token = script.dataset.token;
  const csrf = script.dataset.csrf;
  const botao = document.getElementById("ir");
  const status = document.getElementById("status");
  const nomeInput = document.getElementById("nome");

  botao.addEventListener("click", async () => {
    botao.disabled = true;
    status.textContent = "Aguardando a passkey...";
    try {
      const r1 = await fetch("/register/options?t=" + encodeURIComponent(token));
      if (!r1.ok) throw new Error("nao foi possivel preparar o registro");
      const opcoes = await r1.json();

      const cred = await navigator.credentials.create({
        publicKey: opcoesParaCredentialCreation(opcoes),
      });

      const r2 = await fetch("/register/verify", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          token: token,
          csrf: csrf,
          credential: credentialParaJSON(cred),
          nome: nomeInput.value || "passkey",
        }),
      });
      if (!r2.ok) throw new Error("registro recusado");

      status.textContent = "Passkey registrada.";
    } catch (e) {
      status.textContent = "Falhou: " + e.message;
      botao.disabled = false;
    }
  });
})();
