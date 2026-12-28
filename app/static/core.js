// Kleine hulpmiddelen: elementen, iconen, API, meldingen, vensters en menu's.
// Tekst gaat altijd als tekst de pagina in: namen uit Cloudflare en Docker worden nooit als HTML gelezen.
export function h(tag, props = {}, ...children) {
  const el = document.createElement(tag);
  for (const [key, value] of Object.entries(props || {})) {
    if (value === undefined || value === null || value === false) continue;
    if (key.startsWith("on")) el.addEventListener(key.slice(2), value);
    else if (key === "class") el.className = value;
    else if (["value", "checked", "disabled", "hidden", "required"].includes(key)) el[key] = value;
    else el.setAttribute(key, value === true ? "" : value);
  }
  el.append(...children.flat(Infinity).filter((c) => c !== null && c !== undefined && c !== false && c !== ""));
  return el;
}

const PATHS = {
  download: "M12 3v12M7 10l5 5 5-5M4 21h16",
  home: "M3 11l9-8 9 8M5 9v12h14V9", bell: "M6 9a6 6 0 0112 0c0 6 2.500 8 2.500 8h-17S6 15 6 9M10 21h4",
  lock: "M5 11h14v10H5zM8 11V7a4 4 0 018 0v4", cloud: "M7 18a5 5 0 01-.5-10A6 6 0 0118 9a4.500 4.500 0 01-.5 9z",
  users: "M16 20v-2a4 4 0 00-4-4H6a4 4 0 00-4 4v2M9 10a4 4 0 100-8 4 4 0 000 8zM22 20v-2a4 4 0 00-3-3.900",
  log: "M8 6h13M8 12h13M8 18h13M3 6h.01M3 12h.01M3 18h.01",
  gear: "M12 15a3 3 0 100-6 3 3 0 000 6zM19 12l2 1-2 4-2-1-2 1v3H9v-3l-2-1-2 1-2-4 2-1v-2L3 9l2-4 2 1 2-1V2h6v3l2 1 2-1 2 4-2 1z",
  open: "M14 4h6v6M20 4l-9 9M18 14v6H4V6h6", pulse: "M3 12h4l3 8 4-16 3 8h4",
  edit: "M12 20h9M16.500 3.500a2.100 2.100 0 013 3L7 19l-4 1 1-4z", dots: "M5 12h.01M12 12h.01M19 12h.01",
  globe: "M12 22a10 10 0 100-20 10 10 0 000 20zM2 12h20M12 2a15 15 0 010 20M12 2a15 15 0 000 20",
  stop: "M12 22a10 10 0 100-20 10 10 0 000 20zM5 5l14 14", play: "M7 4l13 8-13 8z", trash: "M3 6h18M8 6V4h8v2M19 6l-1 15H6L5 6",
  back: "M19 12H5M12 19l-7-7 7-7", x: "M6 6l12 12M18 6L6 18", menu: "M4 7h16M4 12h16M4 17h16", refresh: "M21 12a9 9 0 11-3-6.700M21 3v6h-6",
  sun: "M12 17a5 5 0 100-10 5 5 0 000 10zM12 1v2M12 21v2M4 4l2 2M18 18l2 2M1 12h2M21 12h2M4 20l2-2M18 6l2-2",
  moon: "M21 13A9 9 0 1111 3a7 7 0 0010 10z", logout: "M9 21H5V3h4M16 17l5-5-5-5M21 12H9",
};
export function icon(name) {
  const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  const look = { viewBox: "0 0 24 24", fill: "none", stroke: "currentColor", "stroke-width": name === "dots" ? 3 : 1.7,
    "stroke-linecap": "round", "stroke-linejoin": "round", "aria-hidden": "true" };
  for (const [key, value] of Object.entries(look)) svg.setAttribute(key, value);
  const path = document.createElementNS(svg.namespaceURI, "path");
  path.setAttribute("d", PATHS[name]);
  svg.append(path);
  return svg;
}
export const iconButton = (name, label, onclick, extra = {}) =>
  h("button", { type: "button", class: "icon", title: label, "aria-label": label, onclick, ...extra }, icon(name));
export const iconLink = (name, label, href, extra = {}) =>
  h("a", { class: "icon", title: label, "aria-label": label, href, ...extra }, icon(name));

// Tijdens een trage actie staat de knop uit, zodat twee keer klikken niets dubbel doet.
export function button(label, onclick, kind = "", extra = {}) {
  const el = h("button", { type: "button", class: `btn ${kind}`.trim(), ...extra, onclick: async (event) => {
    if (el.disabled) return;
    el.disabled = true;
    try { await onclick(event); } catch (error) { toast(error.message, "error"); } finally { el.disabled = false; }
  } }, label);
  return el;
}

export class ApiError extends Error {
  constructor(message, data = {}, status = 0) { super(message); this.data = data; this.status = status; }
}
let onLoggedOut = () => {};
export const whenLoggedOut = (work) => { onLoggedOut = work; };
export async function api(path, body) {
  let response;
  try {
    response = await fetch(path, body === undefined ? {} :
      { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
  } catch (e) { throw new ApiError("Geen verbinding met Gate."); }
  const data = await response.json().catch(() => ({}));
  if (response.status === 401 && path !== "/api/login") onLoggedOut();
  if (!response.ok) throw new ApiError(data.error || "Er ging iets mis.", data, response.status);
  return data;
}

// Een bestand dat pas na controle wordt gegeven: ophalen en dan als download aanbieden.
export async function download(path, body, name) {
  let response;
  try { response = await fetch(path, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) }); }
  catch (e) { throw new ApiError("Geen verbinding met Gate."); }
  if (response.status === 401) onLoggedOut();
  if (!response.ok) throw new ApiError((await response.json().catch(() => ({}))).error || "Er ging iets mis.", {}, response.status);
  const url = URL.createObjectURL(await response.blob()), link = h("a", { href: url, download: name });
  document.body.append(link); link.click(); link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 60000);
}

export function toast(message, kind = "") {
  const el = h("div", { class: `toast ${kind}` }, message), box = document.getElementById("toasts");
  box.append(el);
  if (box.showPopover) { try { box.hidePopover(); } catch (e) { /* stond nog dicht */ } box.showPopover(); }  // boven een open venster
  setTimeout(() => el.remove(), kind ? 8000 : 3500);
}

// Een venster is er alleen voor bevestigen en voor codes. Met lock kan het niet per ongeluk dicht.
export function dialog(title, content, { lock = () => false } = {}) {
  const close = () => { el.close(); };
  const el = h("dialog", { "aria-label": title, oncancel: (e) => { if (lock()) e.preventDefault(); },
    onclose: () => { if (lock() && el.isConnected) el.showModal(); else el.remove(); } },  // de browser sluit bij twee keer Esc toch
    h("div", { class: "head" }, h("h1", { class: "grow" }, title)), content);
  el.locked = lock;
  document.body.append(el);
  el.showModal();
  return { el, close };
}

// Een venster met een formulier; de fout staat in het venster zelf.
export function codeDialog(title, content, label, submit) {
  const error = h("p", { class: "small error", role: "alert" }), ok = h("button", { type: "submit", class: "btn primary" }, label);
  const box = dialog(title, h("form", { class: "stack", autocomplete: "off", onsubmit: async (event) => {
    event.preventDefault();
    if (ok.disabled) return;
    ok.disabled = true; error.textContent = "";
    try { await submit(box); } catch (e) { error.textContent = e.message; }
    ok.disabled = false;
  } }, content, error, h("div", { class: "actions" }, button("Annuleren", () => box.close()), ok)));
}

export function menu(anchor, items) {
  document.querySelector(".menu")?.remove();
  const el = h("div", { class: "menu", role: "menu" }, items.filter(Boolean).map(([name, label, run, kind]) =>
    h("button", { type: "button", role: "menuitem", class: kind, onclick: () => { close(); run(); } }, icon(name), label)));
  const away = (e) => { if (e.type === "keydown" ? e.key === "Escape" : !el.contains(e.target)) close(); };
  const close = () => { el.remove(); for (const type of ["click", "keydown", "scroll"]) removeEventListener(type, away, true); };
  document.body.append(el);
  const rect = anchor.getBoundingClientRect();
  el.style.top = `${Math.max(8, Math.min(rect.bottom + 4, innerHeight - el.offsetHeight - 8))}px`;
  el.style.left = `${Math.max(8, Math.min(rect.right - el.offsetWidth, innerWidth - el.offsetWidth - 8))}px`;
  setTimeout(() => { if (el.isConnected) for (const type of ["click", "keydown", "scroll"]) addEventListener(type, away, true); });
  el.querySelector("button")?.focus();
}

export function themeSwitch() {
  const box = h("div", { class: "segment", role: "group", "aria-label": "Weergave" });
  const draw = () => box.replaceChildren(...[["auto", "Automatisch"], ["light", "Licht"], ["dark", "Donker"]].map(([value, label]) => {
    const on = document.documentElement.dataset.choice === value;
    return h("button", { type: "button", title: label, "aria-label": label, "aria-pressed": String(on), class: on ? "active" : "",
      onclick: () => { window.setTheme(value); draw(); } }, value === "auto" ? "Auto" : icon(value === "light" ? "sun" : "moon"));
  }));
  draw();
  return box;
}

export const brand = () => h("div", { class: "brand" }, h("img", { src: "/logo.svg", alt: "" }), h("span", {}, "Gate"));
export const options = (select, list, current = "") => {
  select.replaceChildren(...list.map(([value, text]) => h("option", { value }, text)));
  select.value = list.some(([value]) => value === current) ? current : list[0]?.[0] ?? "";
};
export const field = (label, input, extra = "") => h("label", { class: `field ${extra}`.trim() }, label, input);
export const check = (label, input, extra = "") => h("label", { class: `check ${extra}`.trim() }, input, h("span", {}, label));
export const plural = (n, one, many) => `${n} ${n === 1 ? one : many}`;
export const when = (value) => {
  const date = new Date(value);
  return value && !Number.isNaN(date.getTime())
    ? date.toLocaleString("nl-NL", { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" }) : "";
};
export const empty = (text) => h("div", { class: "row soft" }, text);
export const dot = (level, label) => h("span", { class: `dot ${level || ""}`, title: label, role: label ? "img" : null, "aria-label": label });
