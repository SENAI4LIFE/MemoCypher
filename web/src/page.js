// The page: it takes a file, asks for what the file needs, opens it, and offers the content
// for saving. The content is never shown or run in the page.
import { codeOf, credentialFor, open, outputName } from "./open.js";
import { text } from "./texts.js";

const UNITS = ["B", "KB", "MB", "GB", "TB"];

export function startPage(unlockWith) {
  const part = Object.fromEntries([...document.querySelectorAll("[id]")].map((e) => [e.id, e]));
  let language = navigator.language.toLowerCase().startsWith("pt") ? "pt" : "en";
  let file = null;
  let needs = null;
  let status = null;
  let attempt = null;

  function describe() {
    document.documentElement.lang = language;
    document.title = text(language, "title");
    for (const element of document.querySelectorAll("[data-text]")) {
      element.textContent = text(language, element.dataset.text);
    }
    part.chosen.textContent = file ? `${file.name} (${size(file.size)})` : "";
    part.save.textContent = text(language, "save", { name: part.save.download });
    part.status.textContent = status ? text(language, status.name, status.values) : "";
    part.status.className = status?.kind ?? "";
  }

  function size(bytes) {
    const power = Math.min(Math.floor(Math.log2(bytes || 1) / 10), UNITS.length - 1);
    const digits = { maximumFractionDigits: power ? 1 : 0 };
    return `${(bytes / 1024 ** power).toLocaleString(language, digits)} ${UNITS[power]}`;
  }

  function say(name, kind, values) {
    status = { name, kind, values };
    describe();
  }

  function clear() {
    attempt?.abort();
    attempt = null;
    status = null;
    part.open.disabled = false;
    part.save.hidden = true;
    URL.revokeObjectURL(part.save.href);
    describe();
  }

  async function choose(chosen) {
    if (!chosen) return;
    file = chosen;
    ask(null);
    clear();
    try {
      const credential = await credentialFor(chosen);
      if (file === chosen) ask(credential);
    } catch (error) {
      if (file === chosen) say(codeOf(error), "error");
    }
  }

  function ask(credential) {
    needs = credential;
    for (const name of ["passphrase", "keyfile"]) {
      const group = part[`with-${name}`];
      group.hidden = group.disabled = name !== needs;
    }
    part.open.hidden = !needs;
    if (needs) part[needs].focus();
  }

  async function start() {
    clear();
    attempt = new AbortController();
    const { signal } = attempt;
    part.open.disabled = true;
    say(needs === "passphrase" ? "checking" : "opening", "busy", { percent: 0 });
    const credential = needs === "passphrase"
      ? { passphrase: part.passphrase.value }
      : { keyfile: part.keyfile.files[0] };
    const report = (percent) => say("opening", "busy", { percent });
    try {
      const content = await open(file, credential, { report, signal, unlockWith });
      if (!signal.aborted) offer(content);
    } catch (error) {
      if (!signal.aborted) fail(codeOf(error));
    }
  }

  function fail(code) {
    clear();
    say(code, "error");
    if (code === "wrong-passphrase") part.passphrase.select();
  }

  function offer(content) {
    ask(null);
    clear();
    part.save.href = URL.createObjectURL(content);
    part.save.download = outputName(file.name);
    part.save.hidden = false;
    say("opened", "done");
    part.save.focus();
  }

  part.file.addEventListener("change", () => {
    choose(part.file.files[0]);
    part.file.value = "";
  });
  part.show.addEventListener("change", () => {
    part.passphrase.type = part.show.checked ? "text" : "password";
  });
  part.form.addEventListener("submit", (event) => {
    event.preventDefault();
    start();
  });
  part.language.addEventListener("click", () => {
    language = language === "pt" ? "en" : "pt";
    describe();
  });
  for (const type of ["dragover", "drop"]) {
    document.addEventListener(type, (event) => {
      if (event.target === part.keyfile) return;
      event.preventDefault();
      if (type === "drop") choose(event.dataTransfer.files[0]);
    });
  }
  describe();
  part.form.hidden = false;
}
