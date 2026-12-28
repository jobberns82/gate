// Instellingen: koppelingen, pushmeldingen, containers zonder melding, back-up en beveiliging.
import { h, api, button, field, check, dialog, toast } from "./core.js";
import { store, load } from "./store.js";
import { confirmAction, go } from "./actions.js";
import { head, ignore } from "./pages.js";

const card = (title, ...content) => h("div", { class: "panel glass card" }, h("h2", {}, title), ...content);
const foot = (...content) => h("div", { class: "foot" }, ...content);
const say = (node, text, kind = "") => { node.className = `small ${kind}`; node.textContent = text; };
const secret = (name, autocomplete) => h("input", { name, type: "password", autocomplete, required: true });

export async function settings(page, _rest, app) {
  const data = await api("/api/settings");
  page.append(head("Instellingen"), h("div", { class: "grid cards" },
    h("div", { class: "column" }, connections(data), password()), h("div", { class: "column" }, push(), ignored(data), backup(), twoFactor(app), passkeys(app))),
    h("p", { class: "small soft" }, `Gate ${store.session.version}`));
}

function connections(data) {
  const f = {
    domain: h("input", { placeholder: "voorbeeld.nl", autocapitalize: "none", spellcheck: "false", autocomplete: "off" }),
    cf_token: h("input", { type: "password", autocomplete: "new-password" }),
    server_ip: h("input", { placeholder: "192.168.1.10", inputmode: "decimal", autocomplete: "off" }),
    cert_email: h("input", { type: "email", autocomplete: "off" }),
  };
  const staging = h("input", { type: "checkbox" }), state = h("p", { class: "small", role: "status" }), save = h("button", { type: "submit", class: "btn primary" }, "Opslaan en testen");
  const fill = (values) => {
    for (const key of ["domain", "server_ip", "cert_email"]) f[key].value = values[key];
    f.cf_token.value = ""; f.cf_token.placeholder = values.cf_token_set ? "Opgeslagen (leeg laten om te houden)" : "Nog niet ingevuld";
    staging.checked = values.acme_staging;
  };
  fill(data);
  const submit = async (event) => {
    event.preventDefault();
    if (save.disabled) return;
    save.disabled = true; say(state, "Opslaan en uitlezen…", "soft");
    try {
      fill(await api("/api/settings", { acme_staging: staging.checked, ...Object.fromEntries(Object.entries(f).map(([key, node]) => [key, node.value])) }));
      await load(true);
      const now = store.data;
      if (store.error || !now) say(state, `Opgeslagen. ${store.error}`, "error");
      else if (now.complete) say(state, "Opgeslagen. Alles is uitgelezen.", "good");
      else say(state, [now.missing.length ? `Opgeslagen. Nog invullen: ${now.missing.join(", ")}.` : "Opgeslagen.", ...now.errors].join(" "), "error");
    } catch (e) { say(state, e.message, "error"); }
    save.disabled = false;
  };
  return h("form", { class: "panel glass card", autocomplete: "off", onsubmit: submit }, h("h2", {}, "Koppelingen"),
    field("Domein", f.domain), field("Cloudflare API-token", f.cf_token), field("IP-adres van deze server", f.server_ip),
    h("p", { class: "small soft" }, "Adres waarop Gate bereikbaar is, ook voor tunnelroutes en lokale DNS."),
    field("E-mailadres voor certificaten", f.cert_email), check("Testcertificaten (Let's Encrypt staging)", staging), state, foot(save));
}

// ---------- pushmeldingen ----------
const TYPES = [["denied", "Geweigerde inlogpoging"], ["tunnel", "Tunnel niet verbonden"], ["open", "Dienst extern zonder beveiliging"],
  ["cert", "Certificaat verloopt of ontbreekt"], ["down", "Dienst reageert niet meer"], ["success", "Geslaagde inlog"]];
const keyBytes = (key) => Uint8Array.from(atob(key.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));

function push() {
  const state = h("p", { class: "small soft", role: "status" }, "Laden…"), actions = foot(), types = h("div", { class: "stack" });
  const boxes = Object.fromEntries(TYPES.map(([key]) => [key, h("input", { type: "checkbox", disabled: true })]));
  types.append(...TYPES.map(([key, label]) => check(label, boxes[key])));
  types.addEventListener("change", async (event) => {
    try { await api("/api/push/types", { types: Object.fromEntries(Object.entries(boxes).map(([key, box]) => [key, box.checked])) }); }
    catch (e) { event.target.checked = !event.target.checked; say(state, e.message, "error"); }  // het scherm toont wat er echt is opgeslagen
  });
  async function draw() {
    actions.replaceChildren();
    let registration, subscription;
    try {
      const info = await api("/api/push");
      for (const [key, box] of Object.entries(boxes)) { box.checked = info.types[key] === true; box.disabled = false; }
      if (!window.isSecureContext) return say(state, "Aanmelden vereist een https-adres, niet het IP-adres.", "soft");
      if (!("serviceWorker" in navigator) || !("PushManager" in window)) return say(state, "Niet beschikbaar in deze browser. Op iPhone: voeg Gate toe aan het beginscherm en open de app daar.", "soft");
      registration = await navigator.serviceWorker.register("/sw.js");
      subscription = await registration.pushManager.getSubscription();
      if (subscription) await api("/api/push/subscribe", { subscription });  // na een nieuwe datamap kent de server dit apparaat niet meer
    } catch (e) { return say(state, "Pushmeldingen konden niet worden geladen.", "error"); }
    say(state, subscription ? "Ingeschakeld op dit apparaat." : "Uitgeschakeld op dit apparaat.", "soft");
    const toggle = button(subscription ? "Uitschakelen" : "Inschakelen", async () => {
      try {
        if (subscription) {
          await api("/api/push/unsubscribe", { endpoint: subscription.endpoint });
          await subscription.unsubscribe();
        } else {
          // Eerst toestemming vragen: de iPhone eist dat dit direct op de tik volgt.
          if ((await Notification.requestPermission()) !== "granted") return say(state, "Meldingen zijn geblokkeerd. Sta ze toe in de apparaatinstellingen.", "error");
          const ready = await navigator.serviceWorker.ready, { key } = await api("/api/push");
          await api("/api/push/subscribe", { subscription: await ready.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: keyBytes(key) }) });
        }
        await draw();
      } catch (e) { say(state, e.message || "Mislukt.", "error"); }
    }, subscription ? "" : "primary");
    actions.append(toggle);
    if (subscription) actions.append(button("Testmelding", async () => {
      try { await api("/api/push/test", { endpoint: subscription.endpoint }); say(state, "Testmelding verstuurd.", "good"); } catch (e) { say(state, e.message, "error"); }
    }));
  }
  draw();
  return card("Pushmeldingen", types, h("p", { class: "small soft" }, "Geldt voor alle apparaten. Controle elke twee minuten."), state, actions);
}

function ignored(data) {
  if (!data.ignored?.length) return null;
  const rows = h("div", { class: "rows" }), box = card("Containers zonder melding", rows);
  rows.append(...data.ignored.map((name) => {
    const line = h("div", { class: "row" }, h("span", { class: "grow cut" }, name), button("Weer melden", async () => {
      await ignore(name, false); line.remove(); if (!rows.children.length) box.remove();
    }));
    return line;
  }));
  return box;
}

// ---------- back-up ----------
function backup() {
  const state = h("p", { class: "small", role: "status" }), file = h("input", { type: "file", accept: ".json,application/json", hidden: true });
  file.addEventListener("change", async () => {
    const chosen = file.files[0];
    file.value = "";
    if (!chosen) return;
    let content;
    try {
      if (chosen.size > 250_000) throw new Error("groot");
      content = JSON.parse(await chosen.text());
      if (!content || content.format !== "gate-backup" || !Array.isArray(content.hosts)) throw new Error("fout");
    } catch (e) { say(state, "Dit is geen back-upbestand van Gate.", "error"); return; }
    say(state, "");
    confirmAction({ title: "Back-up terugzetten", label: "Terugzetten", path: "restore", body: () => ({ backup: content }), done: () => go("#/overzicht"),
      text: `${content.hosts.length} proxy hosts en de instellingen uit deze back-up (${String(content.created || "").slice(0, 10) || "onbekende datum"}) vervangen de huidige configuratie. Bij een fout wordt alles teruggedraaid.` });
  });
  return card("Back-up", h("p", { class: "soft" }, "Instellingen en proxy hosts. Zonder wachtwoord, Cloudflare-token en certificaten."), state, file,
    foot(h("a", { class: "btn", href: "/api/backup", download: "" }, "Downloaden"), button("Terugzetten", () => { say(state, ""); file.click(); })));
}

// ---------- beveiliging ----------
function password() {
  const old = secret("old", "current-password"), fresh = secret("new", "new-password"), again = secret("again", "new-password"), state = h("p", { class: "small", role: "status" });
  return h("form", { class: "panel glass card", onsubmit: async (event) => {
    event.preventDefault();
    if (fresh.value !== again.value) return say(state, "De nieuwe wachtwoorden zijn niet gelijk.", "error");
    try { await api("/api/password", { old: old.value, new: fresh.value }); event.target.reset(); say(state, "Gewijzigd. Andere apparaten zijn uitgelogd.", "good"); }
    catch (e) { say(state, e.message, "error"); }
  } }, h("h2", {}, "Wachtwoord"), h("input", { type: "text", name: "username", autocomplete: "username", value: "gate", hidden: true }),
    field("Huidig wachtwoord", old), field("Nieuw wachtwoord", fresh), field("Herhaal nieuw wachtwoord", again), state, foot(h("button", { type: "submit", class: "btn" }, "Wijzigen")));
}

function passkeys(app) {
  return card("Passkeys", h("p", { class: "soft" }, "Inloggen met Face ID, Touch ID of toegangscode, zonder wachtwoord en code."), foot(button("Beheren", () => app.passkeys.beheer())));
}

// Een venster met een formulier; de fout staat in het venster zelf.
function codeDialog(title, content, label, submit) {
  const error = h("p", { class: "small error", role: "alert" }), ok = h("button", { type: "submit", class: "btn primary" }, label);
  const box = dialog(title, h("form", { class: "stack", autocomplete: "off", onsubmit: async (event) => {
    event.preventDefault();
    if (ok.disabled) return;
    ok.disabled = true; error.textContent = "";
    try { await submit(box); } catch (e) { error.textContent = e.message; }
    ok.disabled = false;
  } }, content, error, h("div", { class: "actions" }, button("Annuleren", () => box.close()), ok)));
}

function twoFactor(app) {
  const on = store.session.tfa === true;
  return card("Tweestapsverificatie", h("p", { class: "soft" }, on ? "Aan. Bij het inloggen vraagt Gate om een code uit de authenticator-app." : "Uit. Voegt bij het inloggen een code uit een authenticator-app toe."),
    foot(button(on ? "Uitzetten" : "Aanzetten", () => (on ? tfaStop(app) : tfaStart(app)))));
}

async function tfaStart(app) {
  const { secret: key } = await api("/api/tfa/start", {});
  const svg = new DOMParser().parseFromString(window.qrSvg(`otpauth://totp/Gate:gate?secret=${key}&issuer=Gate`), "image/svg+xml").documentElement;
  const code = h("input", { inputmode: "numeric", autocomplete: "one-time-code", placeholder: "123456", required: true });
  codeDialog("Tweestapsverificatie aanzetten", [h("p", { class: "soft" }, "Scan de QR-code met Wachtwoorden of een andere authenticator-app en vul daarna de 6 cijfers in."),
    h("div", { class: "qr" }, document.importNode(svg, true)), h("p", { class: "secret mono" }, key), field("Code uit de app", code)], "Aanzetten",
    async (box) => { const { herstel } = await api("/api/tfa/aan", { code: code.value }); box.close(); recovery(herstel, app); });
}

// Deze codes zijn maar één keer te zien: het venster gaat alleen dicht met Klaar.
function recovery(codes, app) {
  let done = false;
  const box = dialog("Herstelcodes bewaren", h("div", { class: "stack" },
    h("p", { class: "soft" }, "Zonder toegang tot de authenticator-app werkt een van deze codes om in te loggen. Elke code werkt één keer. Bewaar ze op een veilige plek."),
    h("div", { class: "codes mono" }, codes.map((c) => h("span", {}, c))),
    h("div", { class: "actions" }, button("Klaar", async () => { done = true; box.close(); await app.start(); }, "primary"))), { lock: () => !done });
}

function tfaStop(app) {
  const pass = secret("password", "current-password"), code = h("input", { autocomplete: "one-time-code", required: true });
  codeDialog("Tweestapsverificatie uitzetten", [field("Wachtwoord", pass), field("Code of herstelcode", code)], "Uitzetten",
    async (box) => { await api("/api/tfa/uit", { password: pass.value, code: code.value }); box.close(); toast("Tweestapsverificatie staat uit."); await app.start(); });
}
