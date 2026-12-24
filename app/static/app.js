(() => {
  "use strict";

  document.addEventListener("submit", (event) => {
    const form = event.target;
    if (!(form instanceof HTMLFormElement)) {
      return;
    }
    const message = form.dataset.confirm;
    if (message && !window.confirm(message)) {
      event.preventDefault();
    }
  });

  document.addEventListener("click", async (event) => {
    const target = event.target;
    if (!(target instanceof Element)) {
      return;
    }
    const button = target.closest("[data-copy-target]");
    if (!(button instanceof HTMLButtonElement)) {
      return;
    }
    const input = document.getElementById(button.dataset.copyTarget || "");
    if (!(input instanceof HTMLInputElement)) {
      return;
    }

    const originalLabel = button.textContent;
    try {
      if (navigator.clipboard && window.isSecureContext) {
        await navigator.clipboard.writeText(input.value);
      } else {
        input.focus();
        input.select();
        document.execCommand("copy");
      }
      button.textContent = "Скопировано";
    } catch (error) {
      input.focus();
      input.select();
      button.textContent = "Выделено";
    }
    window.setTimeout(() => {
      button.textContent = originalLabel;
    }, 1800);
  });
})();
