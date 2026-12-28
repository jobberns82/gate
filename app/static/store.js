// De gegevens van het overzicht: één keer ophalen, alle pagina's kijken mee.
import { api } from "./core.js";

export const store = { data: null, session: null, error: "", busy: false };
const watchers = new Set();
let again = null, running = null, wanted = false;

export function watch(work) { watchers.add(work); return () => watchers.delete(work); }
const tell = () => { for (const work of [...watchers]) { try { work(); } catch (e) { console.error(e); } } };

// Verzoeken lopen nooit door elkaar heen: een oud antwoord kan een nieuw antwoord dus niet overschrijven.
export function load(refresh = false) {
  if (running) { wanted = wanted || refresh; return running.then(() => (wanted ? load(true) : undefined)); }
  wanted = false;
  running = fetchOnce(refresh).finally(() => { running = null; });
  return running;
}

async function fetchOnce(refresh) {
  clearTimeout(again);
  store.busy = true; tell();
  try {
    store.data = await api(`/api/overview${refresh ? "?refresh=1" : ""}`);
    store.error = "";
    // Gate werkt op de achtergrond bij: straks nog een keer vragen.
    if (store.data.updating) again = setTimeout(() => load(), 1500);
  } catch (e) { store.error = e.message; }
  store.busy = false; tell();
}

export function forget() { clearTimeout(again); store.data = null; store.error = ""; }

// Extern gestopt maar nog als proxy host aanwezig betekent gewoon intern.
export const place = (s) => (s.where === "off" && s.rproxy === "ok" ? "home" : s.where);
export const level = (s) => (s.problems.some((p) => p.level === "bad") ? "bad" : s.problems.length ? "warn" : "ok");
export const editable = (s) => !s.host.includes("*") && s.host !== store.data.domain;
export const find = (host) => store.data?.services.find((s) => s.host === host);
export const title = (label) => label.charAt(0).toUpperCase() + label.slice(1);
export const LOCKS = { locked: "Beveiligd", none: "Onbeveiligd", open: "Openbaar", partly: "Deels openbaar", unknown: "Onbekend" };
export const WHERE = { off: "Extern gestopt", outside: "Extern", home: "Intern", orphan: "Alleen DNS", unknown: "Onbekend" };

// Eén oordeel over het geheel, voor de balk bovenaan het overzicht.
export function verdict(data) {
  const bad = data.attention.filter((a) => a.level === "bad").length, warn = data.attention.length - bad;
  const down = data.tunnels.length && data.tunnels.every((t) => t.state === "bad");
  const count = (n, one, many) => `${n} ${n === 1 ? one : many}`;
  if (data.missing.length) return ["warn", "Configuratie vereist", `Ontbreekt bij Instellingen: ${data.missing.join(", ")}.`, "#/instellingen"];
  if (data.stopped) return ["warn", "Noodstop actief", `${data.stopped === 1 ? "1 naam is" : `${data.stopped} namen zijn`} extern gestopt.`, null];
  if (down) return ["bad", "Tunnel niet verbonden", "Diensten zijn extern niet bereikbaar.", "#/cloudflare"];
  if (bad) return ["bad", "Actie vereist", `${count(bad, "kritieke melding", "kritieke meldingen")}${warn ? ` en ${count(warn, "waarschuwing", "waarschuwingen")}` : ""}.`, "#/meldingen"];
  if (!data.complete) return ["warn", "Gegevens onvolledig", "De status kan niet volledig worden vastgesteld.", "#/meldingen"];
  if (!data.tunnels.length) return ["warn", "Geen tunnel gevonden", "Controleer het token en het account.", "#/cloudflare"];
  if (warn) return ["warn", "Controle aanbevolen", `${count(warn, "waarschuwing", "waarschuwingen")}.`, "#/meldingen"];
  return null;
}
