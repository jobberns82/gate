// Overzicht, meldingen, certificaten, Cloudflare, inlogpogingen en logboek.
// Elke pagina tekent alleen opnieuw als haar gegevens echt veranderd zijn.
import { h, api, icon, iconButton, iconLink, button, menu, dot, empty, field, codeDialog, download, when, plural } from "./core.js";
import { store, load, place, level, editable, title, verdict, LOCKS, WHERE } from "./store.js";
import { confirmAction, go } from "./actions.js";
import { serviceMenu, serviceLink } from "./service.js";

export const head = (text, ...extra) => h("div", { class: "head" }, h("h1", { class: "grow" }, text), ...extra);
const row = (state, name, text, side) => h("div", { class: "row two" }, dot(state), h("span", { class: "grow" }, h("b", {}, name),
  text ? h("span", { class: "small soft" }, text) : null), side ? h("span", { class: "small soft side-text" }, side) : null);
const unavailable = (known, text) => empty(known ? text : "Niet beschikbaar.");
const sameDay = (value) => new Date(value).toDateString() === new Date().toDateString();

let filter = "all", query = "";  // blijven staan als je terugkomt op het overzicht

export function overview(page) {
  const banner = h("div"), tiles = h("div", { class: "grid tiles4" }), filters = h("div", { class: "filters", role: "group", "aria-label": "Filter" });
  const list = h("div", { class: "rows panel glass" });
  const search = h("input", { type: "search", placeholder: "Zoeken", "aria-label": "Zoeken", value: query, oninput: () => { query = search.value; drawList(); } });
  const add = h("a", { class: "btn primary", href: "#/nieuw" }, "Nieuwe dienst");
  page.append(head("Overzicht", add), banner, tiles,
    h("div", { class: "head bar" }, filters, h("span", { class: "grow" }), search), list);

  const tile = (name, href, state, strong, soft) => h("a", { class: "panel glass tile4", href }, h("h2", {}, name),
    h("div", { class: "status" }, state ? dot(state) : null, h("b", {}, strong), soft ? h("span", { class: "soft small" }, soft) : null));

  function drawList() {
    const { services } = store.data, find = query.trim().toLowerCase();
    const items = services.filter((s) => (filter === "all" || (filter === "attention" ? s.problems.length : place(s) === filter)) && s.host.includes(find));
    list.replaceChildren(...(items.length ? items.map(serviceRow) : [empty(find || filter !== "all" ? "Niets gevonden." : "Nog geen diensten.")]));
  }

  return () => {
    const { data } = store, { known, services } = data;
    const state = verdict(data);
    banner.replaceChildren(...(state ? [h("div", { class: `banner glass ${state[0]}` }, h("span", { class: "grow" }, h("b", {}, `${state[1]}. `), state[2]),
      data.stopped ? button("Alles hervatten", askResume, "primary") : state[3] ? h("a", { class: "link", href: state[3] }, "Bekijken") : null)] : []));
    const outside = services.filter((s) => s.where === "outside").length, home = services.filter((s) => place(s) === "home").length;
    const tunnel = data.tunnels.some((t) => t.state === "bad") ? "bad" : data.tunnels.some((t) => t.state !== "ok") ? "warn" : "ok";
    const certs = data.certificates.filter((c) => c.in_use), expired = certs.filter((c) => c.state === "bad").length, soon = certs.filter((c) => c.state === "warn").length;
    const today = (data.logins || []).filter((l) => l.action === "login" && sameDay(l.time)), denied = today.filter((l) => !l.allowed).length;
    const lines = data.tunnels.reduce((sum, t) => sum + (t.connections || 0), 0);
    tiles.replaceChildren(
      tile("Diensten", "#/overzicht", null, String(services.length), known.tunnels ? `${outside} extern · ${home} intern` : ""),
      !known.tunnels ? tile("Tunnel", "#/cloudflare", null, "Onbekend") : !data.tunnels.length ? tile("Tunnel", "#/cloudflare", "warn", "Geen")
        : tile("Tunnel", "#/cloudflare", tunnel, data.tunnels.length === 1 ? data.tunnels[0].label : tunnel === "ok" ? "Verbonden" : "Controle nodig", lines ? plural(lines, "verbinding", "verbindingen") : ""),
      !known.certs ? tile("Certificaten", "#/certificaten", null, "Onbekend") : tile("Certificaten", "#/certificaten", expired ? "bad" : soon ? "warn" : certs.length ? "ok" : null,
        expired ? `${expired} verlopen` : soon ? `${soon} verloopt binnenkort` : certs.length ? "Geldig" : "Geen", certs.length ? `nog ${Math.min(...certs.map((c) => c.days))} dagen` : ""),
      tile("Inlogpogingen vandaag", "#/inlogpogingen", denied ? "warn" : null, data.logins === null ? "Onbekend" : String(today.length), data.logins === null ? "" : `${denied} geweigerd`));
    const counts = [["all", "Alles", services.length], ["outside", "Extern", outside], ["home", "Intern", home], ["attention", "Meldingen", services.filter((s) => s.problems.length).length]];
    filters.replaceChildren(...counts.map(([key, label, n]) => h("button", { type: "button", class: filter === key ? "active" : "", "aria-pressed": String(filter === key),
      onclick: () => { filter = key; for (const b of filters.children) { const on = b.dataset.key === key; b.classList.toggle("active", on); b.setAttribute("aria-pressed", String(on)); } drawList(); }, "data-key": key },
      label, h("span", { class: "n" }, !known.tunnels && (key === "outside" || key === "home") ? "–" : String(n)))));
    add.hidden = !data.complete;
    drawList();
  };
}

function serviceRow(s) {
  const spot = place(s), can = editable(s);
  const where = spot === "outside" || spot === "home"
    ? h("span", { class: `where ${spot}`, title: WHERE[spot], role: "img", "aria-label": WHERE[spot] }, icon(spot === "outside" ? "globe" : "home"))
    : h("span", { class: "where", title: WHERE[spot], role: "img", "aria-label": WHERE[spot] }, icon(spot === "off" ? "stop" : "cloud"));
  const state = level(s);
  return h("div", { class: "row svc" }, dot(state, { ok: "In orde", warn: "Let op", bad: "Fout" }[state]),
    h("a", { class: "first", href: serviceLink(s) }, h("b", { class: "cut" }, title(s.label)), h("span", { class: "small soft cut" }, s.host)),
    where, h("span", { class: "addr soft mono cut" }, s.forward ? (s.proxy && s.proxy.kind !== "proxy" ? s.forward : `→ ${s.forward}`) : "Geen proxy host"),
    h("span", { class: "lock soft small cut" }, s.lock ? LOCKS[s.lock] : WHERE[spot]),
    h("span", { class: "tools" },
      s.host.includes("*") ? null : iconLink("open", "Openen", `https://${s.host}`, { target: "_blank", rel: "noopener noreferrer" }),
      can && s.where !== "orphan" ? iconLink("pulse", "Controleren", serviceLink(s, "controle")) : h("span", { class: "icon slot" }),
      can ? iconButton("dots", "Meer", (e) => menu(e.currentTarget, serviceMenu(s))) : null),
    s.problems.map((p) => h("span", { class: `why ${p.level}` }, p.text)));
}

export const askResume = () => confirmAction({ title: "Alle externe toegang hervatten", label: "Hervatten", path: "resume", kind: "primary", body: () => ({}), done: () => go("#/overzicht"),
  text: "De routes die de noodstop verwijderde, worden hersteld. Afzonderlijk gestopte diensten blijven gestopt." });
export const askStop = () => confirmAction({ title: "Noodstop", label: "Alle externe toegang stoppen", path: "stop", confirm: "stop", body: () => ({}), done: () => go("#/overzicht"),
  text: `Alle tunnelroutes van ${store.data.domain} worden verwijderd. Extern is niets meer bereikbaar, intern blijft alles werken. De routes worden bewaard en kunnen worden hersteld.` });

export async function ignore(name, on) {
  const { ignored } = await api("/api/settings");  // altijd vers, zodat een ander apparaat niets kwijtraakt
  await api("/api/settings", { ignored: on ? [...new Set([...ignored, name])] : ignored.filter((n) => n !== name) });
  await load(true);
}

export function alerts(page) {
  const list = h("div", { class: "rows panel glass" });
  page.append(head("Meldingen"), list);
  return () => {
    const { data } = store, hosts = new Map(data.services.map((s) => [s.host, s]));
    const rows = data.errors.map((text) => row("bad", "Gegevens ophalen", text));
    for (const a of data.attention) {
      const service = hosts.get(a.title);
      const link = service ? serviceLink(service) : a.title.startsWith("Tunnel ") ? "#/cloudflare" : a.title.startsWith("Certificaat ") ? "#/certificaten" : null;
      const line = row(a.level, service ? title(service.label) : a.title, a.text);
      if (a.container) line.append(h("span", { class: "tools" }, data.complete ? h("a", { class: "btn", href: `#/nieuw/${encodeURIComponent(a.container)}` }, "Toegang instellen") : null,
        button("Niet nodig", () => ignore(a.container, true))));
      else if (link) line.append(h("a", { class: "link", href: link }, "Bekijken"));
      rows.push(line);
    }
    list.replaceChildren(...(rows.length ? rows : [empty("Geen meldingen.")]));
  };
}

function askCertificate(c) {
  const password = h("input", { type: "password", autocomplete: "current-password", required: true });
  codeDialog("Certificaat downloaden", [h("p", { class: "soft" }, `Een zipbestand met het certificaat van ${c.name} en de geheime sleutel. Bewaar het op een veilige plek.`), field("Wachtwoord", password)], "Downloaden",
    async (box) => { await download("/api/certificates/download", { id: c.id, password: password.value }, `certificaat-${c.name.replace("*.", "")}.zip`); box.close(); });
}

export function certificates(page) {
  const list = h("div", { class: "rows panel glass" });
  page.append(head("Certificaten"), list, h("p", { class: "small soft" }, "Certificaten komen van Let's Encrypt en worden automatisch vernieuwd. De controle loopt via DNS, een open poort is niet nodig."));
  return () => {
    const { data } = store;
    list.replaceChildren(...(data.certificates.length ? data.certificates.map((c) => { const line = row(c.state, c.name,
      `${c.days < 0 ? "Verlopen op" : "Geldig tot"} ${new Date(c.expires).toLocaleDateString("nl-NL", { day: "numeric", month: "long", year: "numeric" })}${c.in_use ? "" : " · niet in gebruik"}`,
      c.days < 0 ? "" : `nog ${plural(c.days, "dag", "dagen")}`);
      line.append(h("span", { class: "tools" }, iconButton("download", "Downloaden", () => askCertificate(c)))); return line; }) : [unavailable(data.known.certs, "Geen certificaten.")]));
  };
}

export function cloudflare(page) {
  const tunnels = h("div", { class: "rows" }), records = h("div", { class: "rows" });
  const rights = [["Account · Cloudflare Tunnel", "Edit"], ["Account · Access: Apps and Policies", "Edit"], ["Account · Access: Audit Logs", "Read"],
    ["Account · Access: Organizations", "Revoke"], ["Zone · Zone", "Read"], ["Zone · DNS", "Edit"]];
  page.append(head("Cloudflare"),
    h("div", { class: "panel glass" }, h("h2", {}, "Tunnel"), tunnels),
    h("div", { class: "panel glass" }, h("h2", {}, "DNS-records zonder route"), records),
    h("div", { class: "panel glass" }, h("h2", {}, "Rechten van het API-token"),
      h("div", { class: "rows" }, rights.map(([name, right]) => h("div", { class: "row" }, h("span", { class: "grow" }, name), h("span", { class: "soft" }, right))))));
  return () => {
    const { data } = store, loose = data.services.filter((s) => s.where === "orphan");
    tunnels.replaceChildren(...(data.tunnels.length ? data.tunnels.map((t) => row(t.state, t.name, t.label + (t.since ? ` sinds ${when(t.since)}` : ""),
      t.connections ? plural(t.connections, "verbinding", "verbindingen") : "")) : [unavailable(data.known.tunnels, "Geen tunnel gevonden.")]));
    records.replaceChildren(...(loose.length ? loose.map((s) => {
      const line = row("warn", s.host, s.problems[0]?.text || "");
      if (editable(s)) line.append(h("span", { class: "tools" }, iconButton("trash", "Verwijderen", () => serviceMenu(s).at(-1)[2]())));
      return line;
    }) : [unavailable(data.known.dns && data.known.tunnels, "Geen losse records.")]));
  };
}

export function logins(page) {
  const list = h("div", { class: "rows" }), known = h("datalist", { id: "emails" });
  const email = h("input", { type: "email", list: "emails", placeholder: "E-mailadres", "aria-label": "E-mailadres", required: true, autocomplete: "off" });
  const revoke = (event) => {
    event.preventDefault();
    const address = email.value.trim();
    confirmAction({ title: "Sessies intrekken", label: "Intrekken", path: "revoke", body: () => ({ email: address }), done: () => { email.value = ""; window.dispatchEvent(new Event("gate-result")); },
      text: `${address} wordt bij alle diensten achter Cloudflare Access uitgelogd.` });
  };
  page.append(head("Inlogpogingen"),
    h("div", { class: "panel glass" }, h("h2", {}, "Sessies intrekken"), h("form", { class: "inline", onsubmit: revoke }, email, known, h("button", { type: "submit", class: "btn" }, "Intrekken"))),
    h("div", { class: "panel glass" }, h("h2", {}, "Recente pogingen via Cloudflare Access"), list));
  return () => {
    const { data } = store;
    list.replaceChildren(...(data.logins?.length ? data.logins.map((l) => row(l.allowed ? "ok" : "bad", l.email,
      `${l.allowed ? (l.action === "logout" ? "Uitgelogd" : "Toegelaten") : "Geweigerd"} · ${l.app}`, `${when(l.time)}${l.ip ? ` · ${l.ip}` : ""}`))
      : [unavailable(data.logins !== null, "Geen inlogpogingen.")]));
    known.replaceChildren(...[...new Set((data.logins || []).map((l) => l.email))].filter((e) => e.includes("@")).map((value) => h("option", { value })));
  };
}

export async function log(page) {
  const list = h("div", { class: "rows panel glass" });
  page.append(head("Logboek"), list);
  const { items } = await api("/api/log");
  list.replaceChildren(...(items.length ? items.map((i) => row(i.ok ? "ok" : "bad", i.ok ? i.title : `${i.title}: mislukt`,
    [i.name, i.error || i.steps.map((s) => s.text).join(", ")].filter(Boolean).join(" · "), when(i.time))) : [empty("Nog niets gewijzigd.")]));
}
