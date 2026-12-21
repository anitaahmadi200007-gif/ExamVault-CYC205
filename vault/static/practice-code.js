"use strict";

// This script only loads on a verified Codespaces practice challenge.
(() => {
  const card = document.querySelector(".practice-card");
  const output = card.querySelector("#practice-code");
  const use = card.querySelector("[data-use-code]");
  const timer = card.querySelector("[data-tick]");
  const status = card.querySelector("[data-code-status]");
  const field = document.querySelector('input[name="code"]');
  const verify = field.form.querySelector(".primary");
  let until = Date.now() + Number(card.dataset.refresh) * 1000;
  let busy = false;
  let follow = false;

  function show(code, message) {
    output.textContent = code;
    status.textContent = message;
    status.hidden = !message;
    use.hidden = !code;
    verify.disabled = !code;
    if (follow) field.value = code;
  }

  use.addEventListener("click", () => {
    follow = true;
    field.value = output.textContent;
    verify.focus();
  });
  field.addEventListener("input", () => { follow = false; });

  async function tick() {
    if (busy) return;
    const left = Math.ceil((until - Date.now()) / 1000);
    if (left > 0) {
      timer.textContent = "Next in " + left + "s";
      return;
    }
    busy = true;
    timer.textContent = "Refreshing…";
    show("", "Getting a new practice code…");
    try {
      // Reuse the password-gated page so expiry and lockouts apply on every refresh.
      const response = await fetch(location.pathname, {cache: "no-store", mode: "same-origin"});
      if (!response.ok) throw new Error("Refresh failed");
      const page = new DOMParser().parseFromString(await response.text(), "text/html");
      const next = page.querySelector(".practice-card");
      if (!next || next.dataset.account !== card.dataset.account) {
        location.replace(location.pathname);
        return;
      }
      const code = next.querySelector("#practice-code").textContent;
      until = Date.now() + Number(next.dataset.refresh) * 1000;
      show(code, code ? "" : next.querySelector("[data-code-status]").textContent);
      timer.textContent = "Next in " + next.dataset.refresh + "s";
    } catch {
      until = Date.now() + 5000;
      show("", "Unable to refresh. Retrying in a few seconds.");
    } finally {
      busy = false;
    }
  }

  show(output.textContent, status.hidden ? "" : status.textContent);
  setInterval(tick, 1000);
  document.addEventListener("visibilitychange", () => {
    if (!document.hidden) tick();
  });
  window.addEventListener("pageshow", (event) => {
    if (event.persisted) location.replace(location.pathname);
  });
})();
