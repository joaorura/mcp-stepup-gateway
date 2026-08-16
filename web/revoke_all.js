// Amarra o botao da tela de revoke-all ao ceremonial de asserção WebAuthn.
// Sec-Fetch-Site e mandado automaticamente pelo navegador em toda chamada
// fetch() same-origin -- nao e algo que este script precise (ou consiga)
// definir na mao; e exatamente essa automacidade que o torna dificil de
// forjar por um chamador que nao seja um navegador de verdade nesta pagina.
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
      const r1 = await fetch("/sessions/revoke-all/options?c=" + encodeURIComponent(cid));
      if (!r1.ok) throw new Error("nao foi possivel preparar a verificacao");
      const opcoes = await r1.json();

      const cred = await navigator.credentials.get({
        publicKey: opcoesParaCredentialRequest(opcoes),
      });

      const r2 = await fetch("/sessions/revoke-all/verify", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          challenge_id: cid,
          csrf: csrf,
          assertion: credentialParaJSON(cred),
        }),
      });
      if (!r2.ok) throw new Error("verificacao recusada");
      const corpo = await r2.json();

      status.textContent = `Revogado: ${corpo.revoked} sessao(oes).`;
    } catch (e) {
      status.textContent = "Falhou: " + e.message;
      botao.disabled = false;
    }
  });
})();
