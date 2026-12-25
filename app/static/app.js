(() => {
  "use strict";

  const photoTypes = new Set([
    "image/jpeg",
    "image/png",
    "image/webp",
    "image/gif",
  ]);
  const maxPhotoBytes = 5 * 1024 * 1024;

  function formatFileSize(bytes) {
    if (bytes < 1024) {
      return `${bytes} Б`;
    }
    if (bytes < 1024 * 1024) {
      return `${Math.ceil(bytes / 1024)} КБ`;
    }
    return `${(bytes / (1024 * 1024)).toFixed(1).replace(".", ",")} МБ`;
  }

  function isAllowedPhoto(file) {
    const type = (file.type || "").toLowerCase();
    if (photoTypes.has(type)) {
      return true;
    }
    return !type && /\.(jpe?g|png|webp|gif)$/i.test(file.name || "");
  }

  function setPhotoStatus(zone, message, kind = "") {
    const status = zone.querySelector("[data-photo-status]");
    if (!(status instanceof HTMLElement)) {
      return;
    }
    status.textContent = message;
    status.hidden = !message;
    status.classList.toggle("paste-status--error", kind === "error");
    status.classList.toggle("paste-status--ok", kind === "ok");
  }

  function renderPhotoList(zone, input) {
    const list = zone.querySelector("[data-photo-list]");
    if (!(list instanceof HTMLElement)) {
      return;
    }
    const files = Array.from(input.files || []);
    list.replaceChildren();
    for (const file of files) {
      const item = document.createElement("li");
      const name = document.createElement("span");
      name.textContent = file.name || "Изображение из буфера";
      const meta = document.createElement("small");
      meta.textContent = formatFileSize(file.size);
      item.append(name, meta);
      list.append(item);
    }
    list.hidden = files.length === 0;
  }

  function collectClipboardImages(clipboardData) {
    const images = [];
    if (clipboardData.items && clipboardData.items.length) {
      for (const item of Array.from(clipboardData.items)) {
        if (item.kind !== "file" || !(item.type || "").startsWith("image/")) {
          continue;
        }
        const file = item.getAsFile();
        if (file) {
          images.push(file);
        }
      }
    }
    if (!images.length && clipboardData.files) {
      for (const file of Array.from(clipboardData.files)) {
        if ((file.type || "").startsWith("image/")) {
          images.push(file);
        }
      }
    }
    return images;
  }

  function isTextEntry(target) {
    if (target instanceof HTMLTextAreaElement) {
      return true;
    }
    return (
      target instanceof HTMLInputElement &&
      !["button", "checkbox", "file", "hidden", "radio", "reset", "submit"].includes(
        target.type
      )
    );
  }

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

  function appendPastedPhotos(zone, input, files) {
    const max = Number.parseInt(zone.dataset.maxPhotos || "5", 10) || 5;
    const existing = Array.from(input.files || []);
    const remaining = Math.max(0, max - existing.length);
    if (remaining === 0) {
      renderPhotoList(zone, input);
      setPhotoStatus(
        zone,
        `Уже прикреплено ${max} фотографий — больше добавить нельзя.`,
        "error"
      );
      return;
    }

    const allowed = [];
    let unsupported = 0;
    let tooLarge = 0;
    let empty = 0;
    for (const file of files) {
      if (!isAllowedPhoto(file)) {
        unsupported += 1;
      } else if (!file.size) {
        empty += 1;
      } else if (file.size > maxPhotoBytes) {
        tooLarge += 1;
      } else {
        allowed.push(file);
      }
    }

    const toAdd = allowed.slice(0, remaining);
    const overLimit = allowed.length - toAdd.length;
    if (!toAdd.length) {
      renderPhotoList(zone, input);
      const reasons = [];
      if (unsupported) {
        reasons.push("неподдерживаемый формат");
      }
      if (empty) {
        reasons.push("пустой файл");
      }
      if (tooLarge) {
        reasons.push("файл больше 5 МБ");
      }
      if (overLimit) {
        reasons.push("превышен лимит количества");
      }
      setPhotoStatus(
        zone,
        reasons.length
          ? `Изображение из буфера не добавлено: ${reasons.join(", ")}. Поддерживаются JPEG, PNG, WebP и GIF до 5 МБ.`
          : "В буфере нет подходящих изображений.",
        "error"
      );
      return;
    }

    if (typeof DataTransfer === "undefined") {
      setPhotoStatus(
        zone,
        "Браузер не поддерживает вставку файлов из буфера. Выберите фотографии вручную.",
        "error"
      );
      return;
    }

    const transfer = new DataTransfer();
    for (const file of existing) {
      transfer.items.add(file);
    }
    for (const file of toAdd) {
      transfer.items.add(file);
    }
    try {
      input.files = transfer.files;
    } catch (error) {
      setPhotoStatus(
        zone,
        "Не удалось добавить файлы из буфера. Выберите фотографии вручную.",
        "error"
      );
      return;
    }

    renderPhotoList(zone, input);
    const notes = [];
    if (unsupported) {
      notes.push(`пропущено файлов неподдерживаемого формата: ${unsupported}`);
    }
    if (empty) {
      notes.push(`пропущено пустых файлов: ${empty}`);
    }
    if (tooLarge) {
      notes.push(`пропущено файлов больше 5 МБ: ${tooLarge}`);
    }
    if (overLimit) {
      notes.push(`не поместилось из-за лимита: ${overLimit}`);
    }
    const added = `Добавлено из буфера: ${toAdd.length}. Всего выбрано: ${
      existing.length + toAdd.length
    } из ${max}.`;
    if (notes.length) {
      setPhotoStatus(zone, `${added} ${notes.join("; ")}.`, "error");
    } else {
      setPhotoStatus(zone, added, "ok");
    }
  }

  document.addEventListener("paste", (event) => {
    const zone = document.querySelector("[data-photo-paste]");
    if (!(zone instanceof HTMLElement)) {
      return;
    }
    const input = zone.querySelector("[data-photo-input]");
    if (!(input instanceof HTMLInputElement) || !event.clipboardData) {
      return;
    }
    const images = collectClipboardImages(event.clipboardData);
    if (!images.length) {
      return;
    }
    // Если в буфере есть и текст, и картинка, не мешаем вставке текста в комментарий.
    if (
      isTextEntry(event.target) &&
      (event.clipboardData.getData("text/plain") || "").trim()
    ) {
      return;
    }
    event.preventDefault();
    appendPastedPhotos(zone, input, images);
  });

  document.addEventListener("change", (event) => {
    const input = event.target;
    if (!(input instanceof HTMLInputElement) || !input.matches("[data-photo-input]")) {
      return;
    }
    const zone = input.closest("[data-photo-paste]");
    if (!(zone instanceof HTMLElement)) {
      return;
    }
    renderPhotoList(zone, input);
    const files = input.files || [];
    const max = Number.parseInt(zone.dataset.maxPhotos || "5", 10) || 5;
    if (files.length > max) {
      setPhotoStatus(
        zone,
        `Можно прикрепить не больше ${max} фотографий — уберите лишние.`,
        "error"
      );
    } else if (files.length) {
      setPhotoStatus(zone, `Выбрано файлов: ${files.length} из ${max}.`, "");
    } else {
      setPhotoStatus(zone, "", "");
    }
  });
})();
