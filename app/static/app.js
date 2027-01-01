// Schil van Gate: inloggen, zijbalk, pagina's en verversen.
import { h, api, icon, iconButton, toast, themeSwitch, brand, whenLoggedOut } from "./core.js";
import { store, load, watch, forget } from "./store.js";
import { takeResult, stepList } from "./actions.js";
import { overview, alerts, certificates, cloudflare, logins, log, askStop } from "./pages.js";
import { create, detail } from "./service.js";
import { settings } from "./settings.js";

const NAV = [["overzicht", "home", "Overzicht", overview], ["meldingen", "bell", "Meldingen", alerts], ["certificaten", "lock", "Certificaten", certificates],
  ["cloudflare", "cloud", "Cloudflare", cloudflare], ["inlogpogingen", "users", "Inlogpogingen", logins], ["logboek", "log", "Logboek", log], ["instellingen", "gear", "Instellingen", settings]];
const root = document.getElementById("root");
const passkeys = window.passkeyUi({ app: "Gate", post: (path, body) => api(`/api/${path}`, body), klas: { ja: "btn primary", nee: "btn" } });
const app = { start, passkeys };
let stop = () => {}, timer = null, starting = null;

const closeDialogs = () => {
  document.querySelector(".menu")?.remove();
  document.querySelectorAll("dialog").forEach((d) => { if (!d.locked?.()) d.close(); });
};

// ---------- inloggen ----------
function login() {
  const { session } = store, first = !session.configured, blocked = first && !session.can_setup;
  const password = h("input", { name: "password", type: "password", placeholder: "Wachtwoord", "aria-label": "Wachtwoord", autocomplete: first ? "new-password" : "current-password", required: true });
  const again = h("input", { name: "again", type: "password", placeholder: "Herhaal wachtwoord", "aria-label": "Herhaal wachtwoord", autocomplete: "new-password", required: true });
  const code = h("input", { name: "code", inputmode: "numeric", autocomplete: "one-time-code", placeholder: "Code of herstelcode", "aria-label": "Code uit de authenticator-app of een herstelcode", spellcheck: "false" });
  const remember = h("input", { type: "checkbox", name: "remember", checked: true });
  const second = h("div", { class: "stack", hidden: true }, code, h("label", { class: "check" }, remember, h("span", {}, "Dit apparaat 30 dagen onthouden")));
  const error = h("p", { class: "small error", role: "alert" }), submit = h("button", { class: "btn primary", type: "submit" }, first ? "Wachtwoord instellen" : "Inloggen");
  const pass = h("button", { type: "button", class: "btn pk-login", hidden: true }, "Inloggen met passkey");
  const send = async (event) => {
    event.preventDefault();
    if (submit.disabled) return;
    error.className = "small error"; error.textContent = "";
    if (first && password.value !== again.value) { error.textContent = "De wachtwoorden zijn niet gelijk."; return; }
    submit.disabled = true;
    try {
      await api(first ? "/api/setup" : "/api/login", { password: password.value, ...(second.hidden ? {} : { code: code.value, remember: remember.checked }) });
      await start();
    } catch (e) {
      error.textContent = e.message;
      if (e.data?.need2fa) { error.className = "small soft"; second.hidden = false; code.focus(); } else if (second.hidden) password.select(); else code.select();
    }
    submit.disabled = false;
  };
  const form = blocked ? h("div", { class: "glass box" }, brand(), h("p", { class: "soft" }, "Stel het wachtwoord in via het lokale netwerk, met het IP-adres van de server."))
    : h("form", { class: "glass box", onsubmit: send }, brand(), h("input", { type: "text", name: "username", autocomplete: "username", value: "gate", hidden: true }),
      first ? h("p", { class: "small soft" }, "Kies een wachtwoord van minstens 8 tekens.") : null, password, first ? again : null, second, error, submit, first ? null : pass);
  root.replaceChildren(h("div", { class: "login" }, form, h("div", { class: "under" }, h("span", { class: "small soft" }, `Gate ${session.version}`), themeSwitch())));
  if (!first) {
    passkeys.koppel(pass, { klaar: start, fout: (text) => { error.className = "small error"; error.textContent = text; } });
    passkeys.toon(pass);
  }
  if (!blocked) password.focus();
}

// ---------- schil ----------
function shell() {
  const main = h("main"), problem = h("div"), result = h("div"), view = h("div");
  const badge = h("span", { class: "pill", hidden: true });
  const links = NAV.map(([id, symbol, label]) => h("a", { href: `#/${id}`, "data-id": id }, icon(symbol), h("span", {}, label), id === "meldingen" ? badge : null));
  const refresh = iconButton("refresh", "Opnieuw uitlezen", () => load(true));
  const halt = h("button", { type: "button", class: "btn halt", hidden: true, onclick: askStop }, icon("stop"), "Noodstop");
  const burger = iconButton("menu", "Menu", () => toggle(!side.classList.contains("open")), { class: "icon burger", "aria-expanded": "false" });
  const toggle = (open) => { side.classList.toggle("open", open); burger.setAttribute("aria-expanded", String(open)); };
  const leave = async () => { try { await api("/api/logout", {}); } catch (e) { toast(e.message, "error"); } await start(); };
  const side = h("nav", { class: "side", "aria-label": "Menu" }, h("div", { class: "top" }, brand(), refresh, burger),
    h("div", { class: "items" }, links, h("div", { class: "foot" }, halt, themeSwitch(), h("div", { class: "under" }, h("span", {}, `Gate ${store.session.version}`), iconButton("logout", "Uitloggen", leave)))));
  main.append(problem, result, view);
  root.replaceChildren(h("div", { class: "shell" }, side, main));

  let update = null, seen = "", turn = 0;
  const refreshPage = () => {
    refresh.classList.toggle("busy", store.busy);
    problem.replaceChildren(...(store.error ? [h("div", { class: "banner glass bad" }, h("b", { class: "grow" }, store.error), h("button", { type: "button", class: "btn", onclick: () => load() }, "Opnieuw proberen"))] : []));
    const { data } = store;
    if (!data) return;
    const count = data.attention.length + data.errors.length;
    badge.hidden = !count; badge.textContent = String(count);
    badge.classList.toggle("bad", data.errors.length > 0 || data.attention.some((a) => a.level === "bad"));
    halt.hidden = !data.known.tunnels || !data.tunnels.length;
    // Alleen tekenen als er iets veranderd is: zo springt er niets onder je vinger weg.
    const { time, updating, ...rest } = data, now = JSON.stringify(rest);
    if (update && now !== seen) { update(); seen = now; }
  };

  const showResult = () => {
    const done = takeResult();
    result.replaceChildren(...(done ? [h("div", { class: "panel glass result", role: "status" }, h("div", { class: "head" }, h("h2", { class: "grow" }, done.title), iconButton("x", "Sluiten", () => result.replaceChildren())), stepList(done.steps))] : []));
  };

  async function route() {
    const mine = ++turn;
    closeDialogs(); toggle(false); showResult();
    let parts;
    try { parts = location.hash.replace(/^#\//, "").split("/").map(decodeURIComponent); } catch (e) { parts = ["overzicht"]; }
    const [id, ...rest] = parts, page = h("section");
    const active = id === "nieuw" || id === "dienst" ? "overzicht" : NAV.some((n) => n[0] === id) ? id : "overzicht";
    for (const a of links) { a.classList.toggle("active", a.dataset.id === active); if (a.dataset.id === active) a.setAttribute("aria-current", "page"); else a.removeAttribute("aria-current"); }
    update = null; seen = "";
    view.replaceChildren(page);
    window.scrollTo(0, 0);
    const known = id === "nieuw" ? create : id === "dienst" ? detail : NAV.find((n) => n[0] === active)[3];
    if (!store.data) {
      page.append(h("p", { class: "soft" }, "Laden…"));
      await load();
      if (mine !== turn) return;
      if (!store.data && known !== settings && known !== log) { page.replaceChildren(h("p", { class: "soft" }, "Geen gegevens.")); return; }
      page.replaceChildren();
    }
    try {
      const made = await known(page, rest, app);
      if (mine !== turn) return;
      if (typeof made === "function") { update = made; refreshPage(); }
    } catch (e) { console.error(e); if (mine === turn) page.append(h("div", { class: "banner glass bad" }, h("b", {}, e.message || "Deze pagina kon niet worden getoond."))); }
  }

  const unwatch = watch(refreshPage);
  window.addEventListener("hashchange", route);
  window.addEventListener("gate-result", showResult);
  timer = setInterval(() => { if (!document.hidden) load(); }, 60000);
  const back = () => { if (!document.hidden && store.data && Date.now() / 1000 - store.data.time > 60) load(); };  // na een poos op de achtergrond meteen verse gegevens
  document.addEventListener("visibilitychange", back);
  stop = () => { turn++; unwatch(); clearInterval(timer); window.removeEventListener("hashchange", route); window.removeEventListener("gate-result", showResult); document.removeEventListener("visibilitychange", back); stop = () => {}; };
  return route();
}

// Eén start tegelijk: ook als meerdere verzoeken melden dat de sessie voorbij is.
function start() {
  starting ||= begin().finally(() => { starting = null; });
  return starting;
}
async function begin() {
  stop();
  closeDialogs();
  try {
    const response = await fetch("/api/session");
    if (!response.ok) throw new Error((await response.json().catch(() => ({}))).error || "Gate is niet bereikbaar.");
    store.session = await response.json();
  } catch (e) {
    root.replaceChildren(h("div", { class: "login" }, h("div", { class: "glass box" }, brand(), h("p", { class: "soft" }, e instanceof TypeError ? "Gate is niet bereikbaar. Er wordt opnieuw geprobeerd." : e.message))));
    setTimeout(start, 5000);
    return;
  }
  forget();
  if (!store.session.logged_in) { login(); return; }
  await shell();
  if (store.data?.missing.length && !location.hash) location.hash = "#/instellingen";
}

whenLoggedOut(() => { if (store.session?.logged_in) { store.session.logged_in = false; start(); } });
start();
