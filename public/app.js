// The page works without this file. It adds search, answers without a page jump, and live progress.
const find = selector => document.querySelector(selector);

function filter() {
  const text = find("#find")?.value.trim().toLowerCase() ?? "", show = find("[name=show]:checked")?.value ?? "";
  if (!find("#list")) return;
  let shown = 0;
  for (const platform of document.querySelectorAll(".platform")) {
    let here = 0;
    for (const row of platform.querySelectorAll("li")) {
      row.hidden = !(row.dataset.name.includes(text) && (!show || row.dataset.state.split(" ").includes(show)));
      here += !row.hidden;
    }
    platform.hidden = !here;
    shown += here;
  }
  find("#none").hidden = shown > 0;
}

// Swaps in a fresh copy of the page and keeps what you typed, picked, opened and focused.
let shown = "";
async function swap(response, active = document.activeElement) {
  if (!response.headers.get("Content-Type")?.startsWith("text/html") || new URL(response.url).origin !== location.origin) return location.reload();
  const next = new DOMParser().parseFromString(await response.text(), "text/html");
  // A parsed copy treats this as normal content, which would hide everything that needs this file.
  for (const fallback of next.querySelectorAll("noscript")) fallback.remove();
  if (new URL(response.url).pathname !== location.pathname) return location.assign(response.url);
  if (!response.ok) return tell(next.querySelector("h1").textContent, next.querySelector(".field > p").textContent);
  if (next.body.innerHTML === shown) return;
  shown = next.body.innerHTML;
  const text = find("#find")?.value, show = find("[name=show]:checked")?.value, caret = active.selectionStart;
  const card = active.closest?.(".card"), place = card ? [...document.querySelectorAll(".card")].indexOf(card) : -1, href = active.getAttribute?.("href");
  for (const open of document.querySelectorAll("details[open][id]")) next.getElementById(open.id)?.setAttribute("open", "");
  const root = document.documentElement;
  root.dataset.calm = "";
  root.dataset.tone = next.documentElement.dataset.tone;
  root.toggleAttribute("data-busy", next.documentElement.hasAttribute("data-busy"));
  document.body.replaceWith(next.body);
  if (text) find("#find").value = text;
  const chosen = show && find(`[name=show][value="${show}"]`);
  if (chosen) chosen.checked = true;
  filter();
  const target = active.id ? document.getElementById(active.id) : href ? find(`a[href="${CSS.escape(href)}"]`) : place >= 0 ? document.querySelectorAll(".card")[place]?.querySelector("button") ?? find("main h2") : find(".notice button");
  if (target?.tagName === "H2") target.tabIndex = -1;
  target?.focus({ preventScroll: true });
  if (active.id === "find") target.setSelectionRange(caret, caret);
}

function tell(title, text) {
  find("#told")?.remove();
  const note = document.createElement("p");
  Object.assign(note, { id: "told", className: "alert", textContent: `${title}. ${text}` });
  note.setAttribute("role", "alert");
  find("main").prepend(note);
}

document.addEventListener("click", event => {
  const button = event.target.closest("button"), box = find("#remove");
  if (button?.dataset.remove) {
    const keys = Number(button.dataset.keys), warning = box.querySelector(".alert");
    box.querySelector("[name=repo]").value = button.dataset.remove;
    box.querySelector("h2 span").textContent = button.dataset.remove.split("/")[1];
    warning.hidden = !keys;
    warning.querySelector("span").textContent = keys === 1 ? "1 file" : `${keys} files`;
    box.showModal();
  } else if (box?.open && (button?.dataset.close !== undefined || event.target === box)) box.close();
});
document.addEventListener("input", filter);
document.addEventListener("keydown", event => {
  if (event.key === "/" && !/INPUT|TEXTAREA/.test(document.activeElement.tagName) && find("#find")) { event.preventDefault(); find("#find").focus(); }
});
document.addEventListener("submit", async event => {
  event.preventDefault();
  const form = event.target, body = new URLSearchParams(new FormData(form));
  const active = document.activeElement; // Disabling the button takes the focus away.
  const pressed = event.submitter ?? form.querySelector("button");
  pressed.disabled = true;
  try { await swap(await fetch(form.action, { method: "POST", body }), active); }
  catch { tell("Not saved", "The connection failed. Try again."); }
  finally { pressed.disabled = false; form.closest("dialog")?.close(); }
});
setInterval(async () => {
  if (!document.documentElement.hasAttribute("data-busy") || document.hidden || find("dialog[open]")) return;
  try { await swap(await fetch(location.href)); } catch { /* Offline for a moment. The next round tries again. */ }
}, 8000);
filter();
