// Een dienst toevoegen, bekijken, bewerken en controleren: allemaal op een eigen pagina.
import { h, api, iconButton, iconLink, menu, dot, field, check, options, empty } from "./core.js";
import { store, place, editable, find, title, LOCKS, WHERE } from "./store.js";
import { confirmAction, runner, stepList, go } from "./actions.js";

export const serviceLink = (s, part = "") => `#/dienst/${encodeURIComponent(s.host)}${part ? `/${part}` : ""}`;
const toService = (host) => () => go(find(host) ? `#/dienst/${encodeURIComponent(host)}` : "#/overzicht");
const input = (name, props = {}) => h("input", { name, autocomplete: "off", spellcheck: "false", autocapitalize: "none", ...props });
const DURATIONS = [["24h", "1 dag"], ["168h", "1 week"], ["730h", "1 maand"]];

// ---------- acties die alleen een bevestiging nodig hebben ----------
const askDisable = (s) => confirmAction({ title: `${title(s.label)}: externe toegang stoppen`, label: "Stoppen", path: "disable", body: () => ({ host: s.host }), done: toService(s.host),
  text: `${s.host} is daarna niet meer extern bereikbaar. Intern blijft de dienst werken. De proxy host en het DNS-record blijven behouden.` });
const askEnable = (s) => confirmAction({ title: `${title(s.label)}: externe toegang hervatten`, label: "Hervatten", path: "enable", kind: "primary", body: () => ({ host: s.host }), done: toService(s.host),
  text: `De tunnelroute wordt hersteld en ${s.host} is weer extern bereikbaar.` });
const askUnlock = (s) => confirmAction({ title: `${title(s.label)}: toegangscontrole verwijderen`, label: "Verwijderen", path: "unlock", confirm: s.host, done: toService(s.host),
  body: () => ({ host: s.host, app_id: s.login.app_id }),
  text: "Daarna geldt alleen een eventuele algemene toegangscontrole. Zonder die controle is een extern gepubliceerde dienst openbaar." });
function askDelete(s) {
  const proxy = h("input", { type: "checkbox", checked: true });
  const has = s.rproxy !== "none" && s.rproxy !== "skip";
  confirmAction({ title: `${title(s.label)} verwijderen`, label: "Verwijderen", path: "delete", confirm: s.host, extra: has ? check("Ook de proxy host verwijderen", proxy) : null,
    body: () => ({ host: s.host, delete_proxy: proxy.checked }), done: toService(s.host),
    text: "De tunnelroute en het bijbehorende DNS-record worden verwijderd. Dit kan niet ongedaan worden gemaakt." });
}

// Alles wat minder vaak nodig is. Verwijderen staat altijd als laatste.
export function serviceMenu(s, here = false) {
  return [
    !here && s.where !== "orphan" ? ["edit", "Bewerken", () => go(serviceLink(s))] : null,
    s.where === "home" && s.proxy ? ["globe", "Extern bereikbaar maken", () => go(serviceLink(s, "extern"))] : null,
    s.where === "outside" && s.exact ? ["stop", "Externe toegang stoppen", () => askDisable(s)] : null,
    s.where === "off" ? ["play", "Externe toegang hervatten", () => askEnable(s)] : null,
    s.login?.removable ? ["lock", "Toegangscontrole verwijderen", () => askUnlock(s)] : null,
    ["trash", "Verwijderen", () => askDelete(s), "danger-text"],
  ].filter(Boolean);
}

// ---------- gedeelde velden ----------
// Geldige certificaten die bij deze naam passen; de server controleert dit ook zelf.
const fitting = (name) => store.data.certificates.filter((c) => c.days >= 0 && c.domains.some((d) => [name, `*.${store.data.domain}`].includes(d.toLowerCase())))
  .map((c) => [String(c.id), `${c.name} · nog ${c.days} dagen`]);

function proxyFields() {
  const f = {
    host: input("host"), port: input("port", { inputmode: "numeric", placeholder: "8080" }), scheme: h("select", { name: "scheme" }),
    certificate: h("select", { name: "certificate" }), websockets: h("input", { type: "checkbox", name: "websockets" }),
  };
  options(f.scheme, [["http", "http"], ["https", "https"]]);
  f.nodes = [field("IP-adres of hostnaam", f.host), field("Poort", f.port), field("Protocol", f.scheme), field("Certificaat", f.certificate), check("Websockets", f.websockets, "wide")];
  return f;
}
function redirectFields() {
  const f = { to: input("redirect_to", { placeholder: "https://nieuw.voorbeeld.nl" }), keep: h("input", { type: "checkbox", checked: true }) };
  f.nodes = [field("Doorsturen naar", f.to, "wide"), check("Pad en zoekopdracht meenemen", f.keep, "wide")];
  return f;
}
function accessFields({ hint = "" } = {}) {
  const f = { policy: h("select", { name: "policy" }), emails: h("textarea", { name: "emails", rows: 3, autocapitalize: "none", spellcheck: "false", placeholder: "naam@voorbeeld.nl" }), duration: h("select", { name: "duration" }) };
  options(f.policy, [["", "E-mailadressen invoeren"], ...store.data.policies.map((p) => [p.id, p.emails.length ? `${p.name} (${p.emails.join(", ")})` : p.name])]);
  options(f.duration, DURATIONS);
  f.policyField = field("Toegestane gebruikers", f.policy); f.policyField.hidden = !store.data.policies.length;
  f.emailsField = field(`E-mailadressen, één per regel${hint}`, f.emails, "wide");
  f.show = () => { f.emailsField.hidden = !f.policyField.hidden && Boolean(f.policy.value); };
  f.policy.addEventListener("change", f.show);
  f.values = () => { const policy = f.policyField.hidden ? "" : f.policy.value; return { policy, emails: policy ? "" : f.emails.value, duration: f.duration.value }; };
  f.nodes = [f.policyField, field("Sessieduur", f.duration), f.emailsField];
  return f;
}
const pageHead = (back, text, ...extra) => h("div", { class: "head" }, iconLink("back", "Terug", back), h("h1", { class: "grow cut" }, text), ...extra);

// ---------- nieuwe dienst ----------
export function create(page, [wanted]) {
  const { data } = store;
  if (!data.complete) {
    page.append(pageHead("#/overzicht", "Nieuwe dienst"), h("div", { class: "panel glass" },
      h("p", {}, data.missing.length ? `Vul eerst bij Instellingen in: ${data.missing.join(", ")}.` : "Niet alle gegevens zijn beschikbaar. Toevoegen kan zodra Gate alles kan uitlezen.")));
    return;
  }
  const f = proxyFields(), r = redirectFields(), a = accessFields({ hint: ". Leeg laten bij bestaande toegangscontrole" });
  const name = input("name", { placeholder: "files", required: true });
  const kind = h("select", { name: "kind" }), container = h("select", { name: "container" }), outside = h("input", { type: "checkbox", name: "outside" });
  const plan = h("ol", { class: "plan small" }), proxyBox = h("div", { class: "contents" }, f.nodes), redirectBox = h("div", { class: "contents" }, r.nodes), accessBox = h("div", { class: "contents" }, a.nodes);
  options(kind, [["proxy", "Dienst (proxy)"], ["redirect", "Doorverwijzing"], ["dead", "404-pagina"]]);
  f.host.value = data.proxy_address || "";

  const choices = [];
  for (const c of [...(data.containers || [])].sort((x, y) => Number(x.covered) - Number(y.covered) || x.name.localeCompare(y.name))) {
    if (!c.ports.length) choices.push({ c, p: { address: c.address, port: "" }, label: `${c.name} · poort zelf invullen` });
    for (const p of c.ports) choices.push({ c, p, label: `${c.name}${c.ports.length > 1 ? ` (poort ${p.port})` : ""}${c.covered ? " · heeft al toegang" : ""}` });
  }
  options(container, [["", "Zelf invullen"], ...choices.map((x, i) => [String(i), x.label])]);

  const act = runner({ path: "add", label: "Toevoegen", title: "Dienst toegevoegd", done: () => toService(`${name.value.trim().toLowerCase()}.${data.domain}`)(),
    body: () => ({ kind: kind.value, name: name.value, outside: outside.checked, host: f.host.value, port: f.port.value, scheme: f.scheme.value, websockets: f.websockets.checked,
      certificate: kind.value === "proxy" ? f.certificate.value : "", redirect_to: r.to.value, keep_path: r.keep.checked, ...a.values() }) });

  function draw() {
    const host = `${name.value.trim().toLowerCase() || "naam"}.${data.domain}`, list = fitting(host);
    options(f.certificate, [["", "Automatisch (aanbevolen)"], ...list, ...(outside.checked ? [] : [["none", "Geen (alleen http)"]])], f.certificate.value);
    proxyBox.hidden = kind.value !== "proxy"; redirectBox.hidden = kind.value !== "redirect"; accessBox.hidden = !outside.checked;
    const secure = f.certificate.value !== "none" || kind.value !== "proxy";
    plan.replaceChildren(...[
      { proxy: `Proxy host voor ${host}`, redirect: `Doorverwijzing voor ${host}`, dead: `404-pagina voor ${host}` }[kind.value],
      secure ? (list.length ? "Bestaand certificaat gebruiken" : "Certificaat aanvragen bij Let's Encrypt") : "Geen certificaat, alleen http",
      ...(outside.checked ? [a.values().policy || a.emails.value.trim() ? "Toegangscontrole in Cloudflare Access" : "Bestaande toegangscontrole controleren", "DNS-record en tunnelroute in Cloudflare"] : ["Cloudflare blijft ongewijzigd"]),
    ].map((text) => h("li", {}, text)));
  }
  let own = false;  // een zelf getypte naam blijft staan
  container.addEventListener("change", () => {
    const picked = choices[container.value === "" ? -1 : Number(container.value)];
    if (!picked) return;
    if (!own) name.value = picked.c.name.toLowerCase().replace(/[^a-z0-9-]/g, "-").replace(/^-+|-+$/g, "");
    f.host.value = picked.p.address || ""; f.port.value = picked.p.port;
    kind.value = "proxy"; draw();
  });
  name.addEventListener("input", () => { own = Boolean(name.value); });
  const form = h("form", { class: "split", onsubmit: act.run, oninput: (e) => { if (!act.feedback[0].contains(e.target)) { act.reset(); draw(); } } },
    h("div", { class: "panel glass" }, h("h2", {}, "Dienst"),
      h("div", { class: "fields" }, choices.length ? field("Container", container, "wide") : null,
        field("Naam", h("span", { class: "suffixed" }, name, h("span", {}, `.${data.domain}`))), field("Soort", kind), proxyBox, redirectBox),
      h("h2", { class: "gap" }, "Toegang"), h("div", { class: "fields" }, check("Extern bereikbaar (via Cloudflare)", outside, "wide"), accessBox)),
    h("div", { class: "panel glass" }, h("h2", {}, "Wat Gate doet"), plan, act.feedback,
      h("div", { class: "actions start" }, act.submit, h("a", { class: "btn", href: "#/overzicht" }, "Annuleren"))));
  page.append(pageHead("#/overzicht", "Nieuwe dienst"), form);
  if (wanted) {  // vanuit een melding: deze container staat al gekozen
    const at = choices.findIndex((x) => x.c.name === wanted);
    if (at >= 0) { container.value = String(at); container.dispatchEvent(new Event("change")); }
  }
  draw();
}

// ---------- bestaande proxy host extern maken ----------
function publish(page, s) {
  const a = accessFields({ hint: ". Leeg laten bij bestaande toegangscontrole" });
  const act = runner({ path: "add", label: "Extern bereikbaar maken", title: `${title(s.label)} is extern bereikbaar`, done: toService(s.host),
    body: () => ({ kind: "proxy", outside: true, name: s.label, host: s.proxy.host, port: String(s.proxy.port || ""), scheme: s.proxy.scheme, websockets: s.proxy.websockets, certificate: "", ...a.values() }) });
  page.append(pageHead(serviceLink(s), `${title(s.label)} extern bereikbaar maken`),
    h("form", { class: "split", onsubmit: act.run, oninput: (e) => { if (!act.feedback[0].contains(e.target)) act.reset(); } },
      h("div", { class: "panel glass" }, h("h2", {}, "Toegang"), h("div", { class: "fields" }, a.nodes)),
      h("div", { class: "panel glass" }, h("h2", {}, "Wat Gate doet"),
        h("ol", { class: "plan small" }, h("li", {}, "Toegangscontrole instellen of controleren"), h("li", {}, `DNS-record voor ${s.host}`), h("li", {}, "Tunnelroute naar Gate"), h("li", {}, "De proxy host blijft ongewijzigd")),
        act.feedback, h("div", { class: "actions start" }, act.submit, h("a", { class: "btn", href: serviceLink(s) }, "Annuleren")))));
}

// ---------- één dienst ----------
export function detail(page, [host, part]) {
  let s = find(host);
  if (!s) { page.append(pageHead("#/overzicht", host || "Dienst"), h("div", { class: "rows panel glass" }, empty("Deze dienst bestaat niet (meer)."))); return; }
  if (part === "extern" && s.where === "home" && s.proxy && editable(s)) { publish(page, s); return; }
  const can = editable(s), notes = h("div"), status = h("dl", { class: "kv" }), checked = h("div", { class: "panel glass" });
  checked.hidden = true;

  let checking = false;
  async function runCheck() {
    if (checking) return;
    checking = true; checked.hidden = false;
    checked.replaceChildren(h("h2", {}, "Controle"), h("p", { class: "soft" }, "Bezig…"));
    let out;
    try { const r = await api("/api/actions/check", { host }); out = [stepList(r.steps), r.error ? h("p", { class: "small error" }, r.error) : null]; }
    catch (e) { out = [h("p", { class: "small error" }, e.message)]; }
    checking = false;
    checked.replaceChildren(h("h2", {}, "Controle"), ...out.filter(Boolean));
  }

  const STATE = { ok: ["ok", "In orde"], bad: ["bad", "Fout"], none: ["", "Niet aanwezig"], skip: ["", "Niet van toepassing"], unknown: ["warn", "Onbekend"] };
  const redraw = () => {
    s = find(host);
    if (!s) return;  // na verwijderen elders: de pagina blijft leesbaar, een actie geeft een duidelijke fout
    notes.replaceChildren(...s.problems.map((p) => h("div", { class: `banner glass ${p.level}` }, h("b", {}, p.text))));
    const line = (label, ...value) => [h("dt", {}, label), h("dd", {}, ...value)];
    const mark = (key) => [dot(STATE[key][0]), STATE[key][1]];
    status.replaceChildren(...[
      line("Adres", s.host.includes("*") ? s.host : h("a", { class: "link", href: `https://${s.host}`, target: "_blank", rel: "noopener noreferrer" }, s.host)),
      line("Bereikbaar", WHERE[place(s)]), line("Doel", s.forward || "Geen proxy host"), line("Proxy", mark(s.rproxy)), line("Tunnel", mark(s.tunnel)), line("DNS", mark(s.dns)),
      s.lock ? line("Beveiliging", LOCKS[s.lock]) : [],
    ].flat());
  };

  page.append(pageHead("#/overzicht", title(s.label),
    s.host.includes("*") ? null : iconLink("open", "Openen", `https://${s.host}`, { target: "_blank", rel: "noopener noreferrer" }),
    can && s.where !== "orphan" ? iconButton("pulse", "Controleren", runCheck) : null,
    can ? iconButton("dots", "Meer", (e) => menu(e.currentTarget, serviceMenu(s, true))) : null),
    notes, h("div", { class: "split" }, h("div", {}, editForm(s, can), can ? accessForm(s) : null), h("div", {}, checked, h("div", { class: "panel glass" }, h("h2", {}, "Status"), status))));
  redraw();
  if (part === "controle" && can) runCheck();
  return redraw;  // alleen de status ververst vanzelf; wat in een formulier is getypt blijft staan
}

function editForm(s, can) {
  const proxy = s.proxy, panel = (...content) => h("div", { class: "panel glass" }, h("h2", {}, "Dienst"), ...content);
  if (!can) return panel(h("p", { class: "soft" }, "Deze naam is alleen in Cloudflare te beheren."));
  if (!proxy) return panel(h("p", { class: "soft" }, s.where === "orphan" ? "Alleen een DNS-record. Verwijderen kan via het menu." : "Geen proxy host in Gate. Alleen de externe toegang is te beheren."));
  if (proxy.kind === "dead") return panel(h("p", { class: "soft" }, "Deze naam toont een 404-pagina. Er is niets te bewerken."));
  const f = proxyFields(), r = redirectFields(), shared = h("input", { type: "checkbox" });
  if (proxy.kind === "redirect") { r.to.value = proxy.redirect_to; r.keep.checked = proxy.keep_path; }
  f.host.value = proxy.host || ""; f.port.value = proxy.port || ""; f.scheme.value = proxy.scheme; f.websockets.checked = proxy.websockets;
  // Het huidige certificaat staat altijd in de lijst en is voorgeselecteerd.
  const current = String(proxy.certificate || ""), list = fitting(s.host), used = list.find(([value]) => value === current);
  const known = store.data.certificates.find((c) => String(c.id) === current);
  if (used) used[1] += " (huidig)";
  else list.unshift(["", !current ? "Geen (huidig)" : known ? `${known.name} (huidig)` : "Huidig certificaat behouden"]);
  if (current && s.where === "home" && !proxy.others.length) list.push(["none", "Geen (alleen http)"]);
  options(f.certificate, list, used ? current : "");
  const act = runner({ path: "edit", label: "Opslaan", title: `${title(s.label)} aangepast`, done: toService(s.host),
    body: () => ({ host: s.host, port: f.port.value, address: f.host.value, scheme: f.scheme.value, websockets: f.websockets.checked, certificate: f.certificate.value,
      shared_ok: shared.checked, redirect_to: r.to.value, keep_path: r.keep.checked }) });
  return h("form", { class: "panel glass", onsubmit: act.run }, h("h2", {}, proxy.kind === "redirect" ? "Doorverwijzing" : "Dienst"),
    h("div", { class: "fields" }, proxy.kind === "redirect" ? r.nodes : f.nodes,
      proxy.others.length ? check(`Geldt ook voor ${proxy.others.join(", ")}. Wijziging bevestigen.`, shared, "wide danger") : null),
    act.feedback, h("div", { class: "actions start" }, act.submit));
}

function accessForm(s) {
  const info = s.login;
  if (!info || s.where === "orphan") return null;
  const panel = (...content) => h("div", { class: "panel glass" }, h("h2", {}, "Toegang"), ...content);
  if (info.mode === "manual" && info.own) return panel(h("p", { class: "soft" }, "Deze toegangscontrole heeft eigen instellingen en is alleen in Cloudflare te wijzigen."));
  const fresh = info.mode === "new" || info.mode === "manual", a = accessFields();
  const own = h("input", { type: "checkbox", checked: !info.own }), shared = h("input", { type: "checkbox" });
  const sharedField = check(`Geldt ook voor ${(info.shared || []).join(", ")}. Wijziging bevestigen.`, shared, "wide danger");
  const act = runner({ path: "login", label: fresh ? "Instellen" : "Opslaan", title: `${title(s.label)}: toegang opgeslagen`, done: toService(s.host),
    body: () => ({ host: s.host, app_id: info.app_id || "", own: info.mode === "manual" || (!fresh && own.checked), shared_ok: shared.checked, ...a.values() }) });
  const mode = () => {
    if (fresh) return;
    const separate = !info.own && own.checked;
    a.policy.value = ""; a.policyField.hidden = !separate || !store.data.policies.length;  // een bestaande lijst kiezen kan alleen bij een nieuwe controle
    a.emails.value = (info.emails || []).join("\n");
    const custom = !separate && !DURATIONS.some(([value]) => value === info.duration);
    options(a.duration, custom ? [[info.duration, `Niet wijzigen (${info.duration})`], ...DURATIONS] : DURATIONS, separate ? "24h" : info.duration);
    sharedField.hidden = separate || !info.shared.length;
    a.show();
  };
  sharedField.hidden = true;
  own.addEventListener("change", mode); mode();
  return h("form", { class: "panel glass", onsubmit: act.run }, h("h2", {}, "Toegang"),
    h("p", { class: "small soft" }, s.where !== "outside" ? "Geldt zodra de dienst extern bereikbaar is." : fresh ? `Wie ${s.host} opent, moet eerst inloggen via Cloudflare Access.` : "Inloggen verloopt via Cloudflare Access."),
    h("div", { class: "fields" }, !fresh && !info.own ? check("Aparte toegangscontrole voor deze dienst", own, "wide") : null, a.nodes, sharedField),
    act.feedback, h("div", { class: "actions start" }, act.submit));
}
