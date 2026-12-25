const $ = (id) => document.getElementById(id);
let tfaOn = false;
let data = null, filter = "all", timer = null, ignored = [];

// Alles via textContent: namen uit Cloudflare en Docker worden nooit als HTML gelezen.
function el(tag, className, ...children) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  node.append(...children.filter((c) => c !== null && c !== undefined && c !== ""));
  return node;
}

async function api(path, body) {
  const response = await fetch(path, body === undefined ? undefined :
    { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
  const result = await response.json().catch(() => ({}));
  if (response.status === 401 && path !== "/api/login") { await start(); }
  if (!response.ok) { const error = new Error(result.error || "Er ging iets mis."); error.data = result; throw error; }
  return result;
}

const when = (value) => {
  const date = new Date(value);
  return value && !Number.isNaN(date.getTime())
    ? date.toLocaleString("nl-NL", { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" }) : "";
};

const row = (level, title, text, extra) =>
  el("div", `row ${level}`, el("i"), el("div", "grow", el("b", "", title), el("span", "", text)),
    extra ? el("small", "", extra) : null);

const empty = (text) => el("p", "empty", text);

function hero() {
  const bad = data.attention.filter((a) => a.level === "bad").length, warn = data.attention.length - bad;
  const down = data.tunnels.length && data.tunnels.every((t) => t.state === "bad");
  let color = "green", title = "Alles operationeel", text = "Tunnel verbonden, geen meldingen.";
  if (data.missing.length) { color = "grey"; title = "Configuratie vereist"; text = `Ontbreekt bij Instellingen: ${data.missing.join(", ")}.`; }
  else if (data.stopped) { color = "orange"; title = "Noodstop actief"; text = `${data.stopped === 1 ? "1 naam is" : `${data.stopped} namen zijn`} extern gestopt.`; }
  else if (down) { color = "red"; title = "Tunnel niet verbonden"; text = "Diensten zijn extern niet bereikbaar."; }
  else if (bad) { color = "red"; title = "Actie vereist"; text = `${bad === 1 ? "1 kritieke melding" : `${bad} kritieke meldingen`}${warn ? ` en ${warn === 1 ? "1 waarschuwing" : `${warn} waarschuwingen`}` : ""}.`; }
  else if (!data.complete) { color = "grey"; title = "Gegevens onvolledig"; text = "De status kan niet volledig worden vastgesteld."; }
  else if (!data.tunnels.length) { color = "orange"; title = "Geen tunnel gevonden"; text = "Controleer het token en het account."; }
  else if (warn) { color = "orange"; title = "Controle aanbevolen"; text = `${warn === 1 ? "1 waarschuwing" : `${warn} waarschuwingen`}.`; }
  $("hero").className = `card hero ${color}`;
  $("hero").querySelector("h2").textContent = title;
  $("hero").querySelector("p").textContent = text;
}

const count = (known, items) => (known ? String(items.length) : "–");

function render() {
  const messages = data.errors.map((e) => el("div", "card message", e));
  $("messages").replaceChildren(...messages);
  hero();
  const known = data.known;
  $("countAll").textContent = data.services.length;
  $("countOutside").textContent = count(known.tunnels, data.services.filter((s) => s.where === "outside"));
  $("countHome").textContent = count(known.tunnels && known.hosts, data.services.filter((s) => place(s) === "home"));
  $("countAttention").textContent = data.complete || data.services.some((s) => s.problems.length) ? String(data.services.filter((s) => s.problems.length).length) : "–";
  // Een melding over een dienst staat al in de lijst zelf. Hier alleen wat niet bij een regel hoort.
  const rows = new Set(data.services.map((s) => s.host));
  const loose = data.attention.filter((a) => !rows.has(a.title));
  $("attentionBlock").hidden = !loose.length;
  $("attention").replaceChildren(...loose.map(attentionRow));
  $("tunnels").replaceChildren(...(data.tunnels.length ? data.tunnels.map((t) => row(t.state, t.name,
    t.label + (t.since ? ` sinds ${when(t.since)}` : ""), t.connections ? `${t.connections} verbindingen` : ""))
    : [empty(known.tunnels ? "Geen tunnel gevonden." : "Niet beschikbaar.")]));
  $("certs").replaceChildren(...(data.certificates.length ? data.certificates.map((c) => row(c.state, c.name,
    `Geldig tot ${new Date(c.expires).toLocaleDateString("nl-NL", { day: "numeric", month: "long", year: "numeric" })}`,
    c.in_use ? "" : "niet in gebruik")) : [empty(known.certs ? "Geen certificaat gevonden." : "Niet beschikbaar.")]));

  $("loginList").replaceChildren(...(data.logins === null ? [empty("Niet beschikbaar.")]
    : data.logins.length ? data.logins.map((l) => row(l.allowed ? "ok" : "bad", l.email,
      `${l.allowed ? (l.action === "logout" ? "Uitgelogd" : "Toegelaten") : "Geweigerd"} · ${l.app}`,
      `${when(l.time)}${l.ip ? ` · ${l.ip}` : ""}`))
    : [empty("Geen inlogpogingen.")]));
  $("emails").replaceChildren(...[...new Set((data.logins || []).map((l) => l.email))].filter((e) => e.includes("@"))
    .map((e) => { const option = el("option"); option.value = e; return option; }));
  $("addButton").hidden = !data.complete;
  $("emergency").hidden = !known.tunnels;
  $("resumeButton").hidden = !data.stopped;
  renderServices();
}

// Een melding over een container heeft twee knoppen: toegang instellen, of dat het niet nodig is.
function attentionRow(a) {
  const container = a.container && (data.containers || []).find((c) => c.name === a.container);
  if (!container) return row(a.level, a.title, a.text);
  const buttons = [];
  if (data.complete) buttons.push(button("Toegang instellen", "primary", () => askAdd(null, container)));
  buttons.push(button("Niet nodig", "secondary", () => ignore(container.name, true)));
  return el("div", `row ${a.level}`, el("i"), el("div", "grow", el("b", "", a.title), el("span", "", a.text)),
    el("div", "buttons", ...buttons));
}

// Containers waarvoor de melding uit staat, met een knop om hem weer aan te zetten.
function renderIgnored() {
  $("ignoredCard").hidden = !ignored.length;
  $("ignoredList").replaceChildren(...ignored.map((name) => el("div", "row grey", el("i"),
    el("div", "grow", el("b", "", name)), el("div", "buttons", button("Weer melden", "secondary", () => ignore(name, false))))));
}

async function ignore(name, on) {
  const next = on ? [...new Set([...ignored, name])] : ignored.filter((n) => n !== name);
  try { fill(await api("/api/settings", { ignored: next })); await load(true); }
  catch (e) { $("messages").replaceChildren(el("div", "card message", e.message)); }
}

const CHIPS = { ok: "in orde", bad: "fout", none: "niet aanwezig", skip: "niet van toepassing", unknown: "onbekend" };
const WHERE = { off: "Extern gestopt", outside: "Extern", home: "Intern", orphan: "Alleen DNS", unknown: "Onbekend" };
// Waar een dienst in de lijst hoort: extern gestopt maar nog als proxy host aanwezig betekent gewoon intern.
const place = (s) => (s.where === "off" && s.rproxy === "ok" ? "home" : s.where);
const LOCKS = { locked: "Beveiligd", none: "Onbeveiligd", open: "Openbaar", partly: "Deels openbaar", unknown: "Beveiliging onbekend" };

function button(text, className, onClick) {
  const node = el("button", className, text);
  node.type = "button";
  node.addEventListener("click", onClick);
  return node;
}

const ICONS = {
  pencil: ["M4 20l1-4L16.5 4.500a2.100 2.100 0 0 1 3 3L8 19l-4 1z", "M14.500 6.500l3 3"],
  pulse: ["M3 12h4l2.500-6 4 12 2.500-6h5"],
  house: ["M4 11l8-7 8 7", "M6 10v10h12V10", "M10 20v-5h4v5"],
  globe: ["M12 3a9 9 0 1 0 0 18a9 9 0 0 0 0-18z", "M3 12h18", "M12 3c2.500 2.500 3.800 5.500 3.800 9s-1.300 6.500-3.800 9c-2.500-2.500-3.800-5.500-3.800-9S9.500 5.500 12 3z"],
  lock: ["M6 11h12v9H6z", "M8.500 11V8a3.500 3.500 0 0 1 7 0v3"],
  trash: ["M4 7h16", "M9 7V4h6v3", "M6 7l1 13h10l1-13", "M10 11v5", "M14 11v5"],
};

function svgIcon(name) {
  const ns = "http://www.w3.org/2000/svg", svg = document.createElementNS(ns, "svg");
  svg.setAttribute("viewBox", "0 0 24 24"); svg.setAttribute("aria-hidden", "true");
  for (const d of ICONS[name]) { const path = document.createElementNS(ns, "path"); path.setAttribute("d", d); svg.append(path); }
  return svg;
}

function iconButton(name, label, className, onClick) {
  const node = button("", `icon ${className}`, onClick);
  node.append(svgIcon(name)); node.title = label; node.setAttribute("aria-label", label);
  return node;
}

// Extern of intern als pictogram (wereldbol of huisje); de overige standen blijven tekst.
function whereBadge(s) {
  const key = place(s), text = WHERE[key];
  if (key !== "outside" && key !== "home") return el("span", `where ${key}`, text);
  const node = el("span", `where ${key} icon-only`, svgIcon(key === "outside" ? "globe" : "house"));
  node.title = text; node.setAttribute("role", "img"); node.setAttribute("aria-label", text);
  return node;
}

// Groen: in orde. Oranje: let op. Rood: er is een fout.
function statusDot(s) {
  const levels = (s.problems || []).map((p) => p.level);
  const key = levels.includes("bad") ? "bad" : levels.includes("warn") ? "warn" : "ok";
  const node = el("i", `state ${key}`);
  node.title = { ok: "Online", warn: "Let op", bad: "Fout" }[key];
  node.setAttribute("role", "img"); node.setAttribute("aria-label", node.title);
  return node;
}

const editable = (s) => !s.host.includes("*") && s.host !== data.domain;

// Externe toegang inschakelen, stoppen of hervatten: dat staat onder het potlood (Dienst bewerken).
const externalOption = (s) => (s.where === "outside" && s.exact) || s.where === "off" || s.where === "home";

// De knoppen staan altijd op dezelfde plek in de regel. Een knop die niet kan, laat een lege plek.
function rowIcons(s) {
  if (!editable(s)) return null;
  const slot = (condition, icon, label, className, onClick) =>
    condition ? iconButton(icon, label, `secondary ${className}`.trim(), onClick) : el("span", "slot");
  // Een scherm met eigen instellingen blijft van Cloudflare; een eigen scherm ernaast kan wel.
  const login = s.login && s.where !== "orphan" && (s.login.mode !== "manual" || !s.login.own);
  return el("div", "icons",
    slot(login, "lock", s.login && s.login.mode === "new" ? "Toegang instellen (inloggen via Cloudflare)" : "Toegang wijzigen", "", () => askLogin(s)),
    slot(s.proxy || externalOption(s), "pencil", "Dienst bewerken", "", () => askEdit(s)),
    slot(s.where !== "orphan", "pulse", "Controleren", "", () => askCheck(s)),
    iconButton("trash", "Verwijderen", "danger", () => askDelete(s)));
}

let pending = null; // de actie die in het venster klaarstaat

function ask({ title, text, ok, path, body, fields = [], confirm = "" }) {
  const form = $("dialogForm");
  form.reset();
  pending = { path, body, done: false };
  $("dialogTitle").textContent = title;
  $("dialogText").textContent = text;
  $("dialogOk").textContent = ok;
  $("dialogOk").hidden = false;
  $("dialogOk").disabled = false;
  $("dialogCancel").textContent = "Annuleren";
  $("addFields").hidden = !fields.includes("add");
  $("dialog").classList.toggle("wide", fields.includes("add"));
  $("proxyField").hidden = !fields.includes("rproxy");
  $("loginFields").hidden = !fields.includes("login") && !fields.includes("add");
  $("ownField").hidden = true;
  $("dialogRemove").hidden = true;
  $("dialogExternal").hidden = true;
  $("sharedField").hidden = true;
  for (const id of ["nameField", "keepHelp", "emailsField", "containerField"]) $(id).hidden = false;
  form.certificate.closest("label").hidden = false;
  form.elements.name.oninput = null;
  form.outside.onchange = null;
  form.own.onchange = null;
  policies(fields.includes("add"));
  $("emailsHelp").textContent = fields.includes("add")
    ? "Eén e-mailadres per regel. Leeg laten bij bestaande toegangscontrole." : "Eén e-mailadres per regel.";
  durations();
  $("openField").hidden = true;
  $("confirmField").hidden = !confirm;
  $("confirmName").textContent = confirm;
  $("steps").replaceChildren();
  $("dialogError").textContent = "";
  $("dialog").showModal();
}

// Keuze tussen zelf adressen typen en een lijst die al in Cloudflare staat.
function policies(adding) {
  const select = $("dialogForm").policy;
  const options = [["", "E-mailadressen invoeren"],
    ...data.policies.map((p) => [p.id, p.emails.length ? `${p.name} (${p.emails.join(", ")})` : p.name])];
  select.replaceChildren(...options.map(([value, text]) => { const o = el("option", "", text); o.value = value; return o; }));
  $("policyField").hidden = !data.policies.length;
  select.onchange = () => { $("emailsField").hidden = $("emailsHelp").hidden = Boolean(select.value); };
  $("emailsHelp").hidden = false;
}

function setOptions(select, options, current) {
  select.replaceChildren(...options.map(([value, text]) => { const o = el("option", "", text); o.value = value; return o; }));
  select.value = options.some(([value]) => value === current) ? current : "";
}

// Geldige certificaten die bij deze naam passen; Gate controleert dit ook zelf.
const fitting = (name) => data.certificates.filter((c) => c.days >= 0
  && c.domains.some((d) => [name, `*.${data.domain}`].includes(d.toLowerCase())))
  .map((c) => [String(c.id), `${c.name} · nog ${c.days} dagen`]);

function askEdit(s) {
  const proxy = s.proxy;
  ask({ title: `${s.label} bewerken`, ok: "Opslaan", path: "edit", fields: ["add"],
    text: "Alleen de proxy host wordt aangepast. Tunnel, DNS en toegang blijven ongewijzigd.",
    body: (f) => ({ host: s.host, port: f.port.value, address: f.host.value, scheme: f.scheme.value,
      websockets: f.websockets.checked, certificate: f.certificate.value, shared_ok: f.shared_ok.checked,
      redirect_to: f.redirect_to.value, keep_path: f.keep_path.checked }) });
  const form = $("dialogForm");
  for (const id of ["outsideField", "nameField", "keepHelp", "loginFields", "containerField"]) $(id).hidden = true;
  const external = s.where === "outside" && s.exact ? ["Externe toegang stoppen", () => askDisable(s)]
    : s.where === "off" ? ["Externe toegang hervatten", () => askEnable(s)]
    : s.where === "home" ? ["Extern bereikbaar maken", () => askAdd(s)] : null;
  if (external) {
    $("dialogExternal").textContent = external[0];
    $("dialogExternal").onclick = () => { $("dialog").close(); external[1](); };
    $("dialogExternal").hidden = false;
  }
  if (!proxy) {  // geen proxy host in Gate: dan valt hier alleen de externe toegang te regelen
    $("addFields").hidden = true; $("dialogOk").hidden = true;
    $("dialogText").textContent = "Geen proxy host in Gate. Alleen de externe toegang is te beheren.";
    return;
  }
  $("kindField").hidden = true;
  const redirect = proxy.kind === "redirect", dead = proxy.kind === "dead";
  $("proxyFields").hidden = redirect || dead; $("redirectFields").hidden = !redirect;
  if (redirect) { form.redirect_to.value = proxy.redirect_to; form.keep_path.checked = proxy.keep_path; }
  if (dead) { $("addFields").hidden = true; $("dialogOk").hidden = true; $("dialogText").textContent = "Deze naam toont een 404-pagina. Er is niets om te bewerken."; return; }
  form.port.value = proxy.port; form.host.value = proxy.host; form.scheme.value = proxy.scheme;
  form.websockets.checked = proxy.websockets;
  // Het huidige certificaat staat altijd in de lijst en is voorgeselecteerd.
  const current = String(proxy.certificate || ""), options = fitting(s.host);
  const used = options.find(([value]) => value === current);
  const known = data.certificates.find((c) => String(c.id) === current);
  if (used) used[1] += " (huidig)";
  else options.unshift(["", !current ? "Geen certificaat (huidig)" : known ? `${known.name} (huidig)` : "Huidig certificaat behouden"]);
  if (current && s.where === "home" && !proxy.others.length) options.push(["none", "Geen certificaat (alleen http)"]);
  setOptions(form.certificate, options, used ? current : "");
  $("sharedField").hidden = !proxy.others.length;
  $("sharedText").textContent = `Geldt ook voor ${proxy.others.join(", ")}. Wijziging bevestigen.`;
}

function askCheck(s) {
  ask({ title: `${s.label} controleren`, ok: "Opnieuw", path: "check", body: () => ({ host: s.host }),
    text: `Controle van de bereikbaarheid van ${s.host}. Er wordt niets gewijzigd.` });
  $("dialogCancel").textContent = "Sluiten";
  $("dialogForm").requestSubmit();
}

const askStop = () => ask({ title: "Noodstop", ok: "Alle externe toegang stoppen", path: "stop", confirm: "stop",
  text: `Alle tunnelroutes van ${data.domain} worden verwijderd. Extern is niets meer bereikbaar, intern blijft alles werken. De routes worden bewaard en kunnen worden hersteld.`,
  body: (f) => ({ confirm: f.confirm.value }) });
const askResume = () => ask({ title: "Alle externe toegang hervatten", ok: "Hervatten", path: "resume", body: () => ({}),
  text: "De door de noodstop verwijderde routes worden hersteld. Afzonderlijk gestopte diensten blijven gestopt." });

$("backupDownload").onclick = () => { window.location.href = "/api/backup"; };
$("backupRestore").onclick = () => { $("backupState").textContent = ""; $("backupFile").click(); };
$("backupFile").onchange = async () => {
  const file = $("backupFile").files[0];
  $("backupFile").value = "";
  if (!file) return;
  let backup;
  try {
    if (file.size > 250_000) throw new Error("groot");
    backup = JSON.parse(await file.text());
    if (!backup || backup.format !== "gate-backup" || !Array.isArray(backup.hosts)) throw new Error("fout");
  } catch { $("backupState").textContent = "Dit is geen back-upbestand van Gate."; return; }
  ask({ title: "Back-up terugzetten", ok: "Terugzetten", path: "restore", body: () => ({ backup }),
    text: `${backup.hosts.length} proxy hosts en de instellingen uit deze back-up (${(backup.created || "").slice(0, 10) || "onbekende datum"}) vervangen de huidige configuratie. Bij een fout wordt alles teruggedraaid.` });
};

async function loadLog() {
  try {
    const { items } = await api("/api/log");
    $("logList").replaceChildren(...(items.length ? items.map((i) => {
      const detail = [i.name, i.error || i.steps.map((s) => s.text).join(", ")].filter(Boolean).join(" · ");
      return row(i.ok ? "ok" : "bad", i.ok ? i.title : `${i.title}: mislukt`, detail, when(i.time));
    }) : [empty("Nog niets gewijzigd.")]));
  } catch (e) { $("logList").replaceChildren(empty(e.message)); }
}

// Een lijst met draaiende containers: kiezen vult naam, adres en poort in. Zonder keuze vul je alles zelf in.
function containerChoice(form, service, container, certificates) {
  const choices = [];
  for (const c of [...(data.containers || [])].sort((a, b) => Number(a.covered) - Number(b.covered) || a.name.localeCompare(b.name))) {
    if (!c.ports.length) choices.push({ c, p: { address: c.address, port: "" }, label: `${c.name} · poort zelf invullen` });
    for (const p of c.ports) choices.push({ c, p, label: `${c.name}${c.ports.length > 1 ? ` (poort ${p.port})` : ""}${c.covered ? " · heeft al toegang" : ""}` });
  }
  $("containerField").hidden = Boolean(service) || !choices.length;
  const select = form.container;
  select.replaceChildren(...[["", "Zelf invullen"], ...choices.map((x, i) => [String(i), x.label])]
    .map(([value, text]) => { const o = el("option", "", text); o.value = value; return o; }));
  select.onchange = () => {
    const picked = choices[Number(select.value)];
    if (!picked) return;
    const name = form.elements.name;
    if (!name.dataset.own) name.value = picked.c.name.toLowerCase().replace(/[^a-z0-9-]/g, "-").replace(/^-+|-+$/g, "");
    form.host.value = picked.p.address || ""; form.port.value = picked.p.port;
    certificates();
  };
  if (container) {  // vanuit een melding: deze container staat al gekozen
    const at = choices.findIndex((x) => x.c.name === container.name);
    if (at >= 0) { select.value = String(at); select.onchange(); }
  }
}

function askAdd(service, container) {
  ask({ title: service ? "Externe toegang inschakelen" : "Dienst toevoegen", text: "", ok: service ? "Inschakelen" : "Toevoegen", path: "add", fields: ["add"],
    body: (f) => ({ kind: f.kind.value, redirect_to: f.redirect_to.value, keep_path: f.keep_path.checked,
      outside: f.outside.checked, name: f.elements.name.value, port: f.port.value, scheme: f.scheme.value, host: f.host.value,
      websockets: f.websockets.checked, certificate: f.certificate.value, policy: f.policy.value,
      emails: f.policy.value ? "" : f.emails.value, duration: f.duration.value }) });
  const form = $("dialogForm");
  $("suffix").textContent = `.${data.domain}`;
  form.host.value = data.proxy_address || "";
  const certificates = () => {
    const options = [["", "Automatisch (aanbevolen)"],
      ...fitting(`${form.elements.name.value.trim().toLowerCase()}.${data.domain}`)];
    if (!form.outside.checked) options.push(["none", "Geen certificaat (alleen http)"]);
    setOptions(form.certificate, options, form.certificate.value);
  };
  delete form.elements.name.dataset.own;
  form.elements.name.oninput = () => { form.elements.name.dataset.own = "1"; certificates(); };
  containerChoice(form, service, container, certificates);
  const kinds = () => {
    const kind = form.kind.value;
    $("proxyFields").hidden = kind !== "proxy";
    $("redirectFields").hidden = kind !== "redirect";
  };
  form.kind.onchange = kinds; form.kind.value = "proxy"; kinds();
  $("kindField").hidden = Boolean(service);
  const mode = () => {
    const outside = form.outside.checked;
    certificates();
    $("loginFields").hidden = !outside;
    $("openField").hidden = true;
    form.allow_open.checked = false;
    $("dialogText").textContent = outside ? "Gate maakt de proxy host, het certificaat, het DNS-record en de tunnelroute. De dienst wordt extern bereikbaar."
      : "Alleen intern: Gate maakt een proxy host met certificaat. Cloudflare blijft ongewijzigd.";
  };
  $("outsideField").hidden = Boolean(service);
  $("keepHelp").hidden = !service;
  form.outside.checked = Boolean(service);
  form.outside.onchange = mode;
  mode();
  // Bij een bestaande proxy host blijft het certificaat zoals het is.
  form.certificate.closest("label").hidden = Boolean(service);
  if (service) {
    form.elements.name.value = service.label;
    const [host, port] = service.forward.split(":");
    form.host.value = host; form.port.value = port || "";
  }
}

const DURATIONS = [["24h", "1 dag"], ["168h", "1 week"], ["730h", "1 maand"]];

function durations(current) {
  const options = DURATIONS.some(([v]) => v === current) || !current ? DURATIONS
    : [[current, `Niet wijzigen (${current})`], ...DURATIONS];
  const select = $("dialogForm").duration;
  select.replaceChildren(...options.map(([value, text]) => { const o = el("option", "", text); o.value = value; return o; }));
  select.value = current || "24h";
}

function askLogin(s) {
  const info = s.login, fresh = info.mode === "new" || info.mode === "manual";
  ask({ title: `Toegang tot ${s.label}`, ok: fresh ? "Maken" : "Opslaan",
    path: "login", fields: ["login"],
    text: fresh ? `Wie ${s.host} opent, moet eerst inloggen via Cloudflare Access.`
      : "Beheer de toegestane gebruikers en de sessieduur.",
    body: (f) => ({ host: s.host, app_id: info.app_id || "", policy: $("policyField").hidden ? "" : f.policy.value,
      emails: !$("policyField").hidden && f.policy.value ? "" : f.emails.value, duration: f.duration.value,
      own: info.mode === "manual" || f.own.checked, shared_ok: f.shared_ok.checked }) });
  if (fresh) return;
  $("dialogRemove").hidden = !info.removable;
  $("dialogRemove").onclick = () => { $("dialog").close(); askUnlock(s); };
  const form = $("dialogForm");
  const mode = () => {
    const own = !info.own && form.own.checked;
    form.emails.value = (info.emails || []).join("\n");
    policies(false);
    $("policyField").hidden = !own || !data.policies.length; // bestaande lijst kiezen kan bij een nieuw scherm
    $("emailsField").hidden = false;
    durations(own ? "" : info.duration);
    $("sharedField").hidden = own || !info.shared.length;
    $("sharedText").textContent = `Geldt ook voor ${info.shared.join(", ")}. Wijziging bevestigen.`;
    $("dialogOk").textContent = own ? "Maken" : "Opslaan";
  };
  $("ownField").hidden = info.own;
  form.own.checked = !info.own;
  form.own.onchange = mode;
  mode();
}

const askUnlock = (s) => ask({ title: `Toegangscontrole van ${s.label} verwijderen`, ok: "Verwijderen", path: "unlock",
  confirm: s.host, body: (f) => ({ host: s.host, app_id: s.login.app_id, confirm: f.confirm.value }),
  text: "Daarna geldt alleen een eventuele algemene toegangscontrole. Zonder die controle is de dienst bij externe publicatie openbaar." });

const askDisable = (s) => ask({ title: `Externe toegang tot ${s.label} stoppen`, ok: "Stoppen", path: "disable",
  text: `De tunnelroute wordt verwijderd en ${s.host} is niet meer extern bereikbaar. Intern blijft de dienst werken. De proxy host en DNS blijven behouden.`,
  body: () => ({ host: s.host }) });
const askEnable = (s) => ask({ title: `Externe toegang tot ${s.label} hervatten`, ok: "Hervatten", path: "enable",
  text: `De tunnelroute wordt hersteld en ${s.host} is weer extern bereikbaar.`, body: () => ({ host: s.host }) });
const askDelete = (s) => ask({ title: `${s.label} verwijderen`, ok: "Verwijderen", path: "delete", confirm: s.host,
  fields: s.rproxy === "none" || s.rproxy === "skip" ? [] : ["rproxy"],
  text: "De tunnelroute en het bijbehorende DNS-record worden verwijderd. Dit kan niet ongedaan worden gemaakt.",
  body: (f) => ({ host: s.host, confirm: f.confirm.value, delete_proxy: f.delete_proxy.checked }) });

const MARKS = { ok: "ok", failed: "bad", undone: "warn", skipped: "warn", warn: "note" };

async function runAction(event) {
  event.preventDefault();
  if (!pending || pending.done) return;
  const form = $("dialogForm"), ok = $("dialogOk");
  ok.disabled = true;
  $("dialogError").textContent = "";
  $("steps").replaceChildren(el("li", "", "Bezig…"));
  try {
    const result = await api(`/api/actions/${pending.path}`, { ...pending.body(form), allow_open: form.allow_open.checked });
    $("steps").replaceChildren(...result.steps.map((s) => el("li", MARKS[s.state] || "", s.text)));
    if (result.needs_open) $("openField").hidden = false;
    $("dialogError").textContent = result.error || "";
    if (result.ok && pending.path !== "check") { pending.done = true; ok.hidden = true; $("addFields").hidden = $("loginFields").hidden = true; $("dialogRemove").hidden = true; $("dialogExternal").hidden = true; $("dialogCancel").textContent = "Sluiten"; }
  } catch (e) { $("steps").replaceChildren(); $("dialogError").textContent = e.message; }
  ok.disabled = false;
  await load(false);
}

function renderServices() {
  if (!data) return;
  const query = $("search").value.trim().toLowerCase();
  const items = data.services.filter((s) => (filter === "all" || (filter === "attention" ? s.problems.length : place(s) === filter))
    && s.host.includes(query));
  $("serviceList").replaceChildren(...(items.length ? items.map(serviceCard)
    : [empty(query || filter !== "all" ? "Niets gevonden." : "Nog geen diensten.")]));
}

const opened = new Set(); // opengeklapte diensten blijven open na verversen

function serviceCard(s) {
  const level = s.problems.some((p) => p.level === "bad") ? "bad" : s.problems.length ? "warn" : "ok";
  const link = el("a", "", s.host);
  if (!s.host.includes("*")) { link.href = `https://${encodeURI(s.host)}`; link.target = "_blank"; link.rel = "noopener noreferrer"; }
  const chips = el("div", "chips", ...["rproxy", "tunnel", "dns"].map((key) => {
    const chip = el("span", `chip ${s[key]}`, { rproxy: "Proxy", tunnel: "Tunnel", dns: "DNS" }[key]);
    chip.title = CHIPS[s[key]]; chip.setAttribute("aria-label", `${key}: ${CHIPS[s[key]]}`);
    return chip;
  }));
  const wrong = ["rproxy", "tunnel", "dns"].some((key) => s[key] === "bad" || s[key] === "unknown");
  const details = el("div", "details", link,
    ...(s.websockets ? [el("p", "meta", "Websockets aan")] : []),
    ...(wrong ? [] : [chips]));
  const toggle = button("", "toggle", () => {
    if (!opened.delete(s.host)) opened.add(s.host);
    show();
  });
  toggle.append(statusDot(s), el("h4", "", s.label), whereBadge(s));
  const show = () => { details.hidden = !opened.has(s.host); toggle.setAttribute("aria-expanded", String(!details.hidden)); };
  show();
  // Smal scherm: tweede regel. Breed scherm: kolommen naast de naam.
  const summary = el("p", "summary", el("span", "address", link.cloneNode(true)),
    el("span", "security", s.lock ? LOCKS[s.lock] : ""),
    el("span", "forward", s.forward ? (s.proxy && s.proxy.kind !== "proxy" ? s.forward : `→ ${s.forward}`) : s.rproxy === "ok" ? "" : "Geen proxy host"));
  summary.addEventListener("click", (e) => { if (!e.target.closest("a")) toggle.click(); });
  return el("article", `card service ${level}`,
    el("div", "service-head", toggle, ...[rowIcons(s)].filter(Boolean)), summary,
    ...(wrong ? [chips] : []), ...s.problems.map((p) => el("p", `problem ${p.level}`, p.text)), details);
}

let again = null; // zolang Gate op de achtergrond bijwerkt, vragen we opnieuw

async function load(refresh) {
  clearTimeout(again);
  $("refresh").classList.add("busy");
  let updating = false;
  try {
    data = await api(`/api/overview${refresh ? "?refresh=1" : ""}`);
    updating = data.updating === true;
    render();
  } catch (e) { $("messages").replaceChildren(el("div", "card message", e.message)); }
  if (updating) again = setTimeout(() => load(false), 1500);
  else $("refresh").classList.remove("busy");
}

function show(tab) {
  document.querySelectorAll("[data-page]").forEach((p) => { p.hidden = p.id !== tab; });
  document.querySelectorAll("[data-tab]").forEach((b) => b.classList.toggle("active", b.dataset.tab === tab));
  document.querySelector("header").classList.remove("open");
  $("menu").setAttribute("aria-expanded", "false");
  window.scrollTo(0, 0);
  if (tab === "log") loadLog();
  if (tab === "settings") refreshPush();
}

function setFilter(value) {
  filter = value;
  document.querySelectorAll("[data-filter]").forEach((b) => b.classList.toggle("on", b.dataset.filter === value));
  renderServices();
}

function fill(settings) {
  const form = $("form");
  for (const name of ["domain", "server_ip", "cert_email"]) form[name].value = settings[name];
  form.acme_staging.checked = settings.acme_staging;
  ignored = settings.ignored || [];
  renderIgnored();
  for (const name of ["cf_token"]) {
    form[name].value = "";
    form[name].placeholder = settings[`${name}_set`] ? "Opgeslagen (leeg laten om te houden)" : "Nog niet ingevuld";
  }
}

async function start() {
  clearInterval(timer);
  clearTimeout(again);
  const session = await (await fetch("/api/session")).json();
  const inside = session.logged_in === true;
  document.querySelector("main").hidden = !inside;
  for (const id of ["tabs", "menu", "refresh", "gear"]) $(id).hidden = !inside;
  $("login").hidden = inside;
  $("loginVoet").hidden = inside;
  $("loginVersie").textContent = session.version ? `Gate ${session.version}` : "";
  document.querySelector("header .right").classList.toggle("login-uit", !inside); // op het inlogscherm staat de schakelaar onder het venster
  document.querySelector(".title").hidden = !inside; // op het inlogscherm staat het logo in de kaart
  if (!inside) {
    data = null;
    const first = !session.configured;
    $("loginTitle").textContent = first ? "Welkom bij Gate" : "Inloggen";
    $("loginTitle").hidden = !first;
    $("loginHelp").textContent = !first ? "" : session.can_setup ? "Kies een wachtwoord van minstens 8 tekens."
      : "Stel het wachtwoord in via het lokale netwerk, met het IP-adres van de server.";
    $("repeat").hidden = !first;
    $("loginForm").hidden = first && !session.can_setup;
    $("loginForm").querySelector("button").textContent = first ? "Wachtwoord instellen" : "Inloggen";
    $("loginForm").dataset.first = first ? "1" : "";
    $("codeField").hidden = true;
    if (first) $("pkLogin").hidden = true; else passkeys.toon($("pkLogin"));
    return;
  }
  $("version").textContent = `Gate ${session.version}`;
  tfaOn = session.tfa === true;
  $("tfaText").textContent = tfaOn ? "Aan. Bij het inloggen vraagt Gate om een code uit je authenticator-app."
    : "Uit. Met een code uit een authenticator-app log je veiliger in.";
  $("tfaButton").textContent = tfaOn ? "Uitzetten…" : "Aanzetten…";
  const settings = await api("/api/settings");
  fill(settings);
  await load(false);
  if (data && data.missing.length) show("settings");
  timer = setInterval(() => { if (!document.hidden) load(false); }, 60000);
}

document.querySelectorAll("[data-tab]").forEach((b) => b.addEventListener("click", () => show(b.dataset.tab)));
document.querySelectorAll("[data-filter]").forEach((b) => b.addEventListener("click", () => setFilter(b.dataset.filter)));
$("search").addEventListener("input", renderServices);
$("refresh").addEventListener("click", () => load(true));
$("menu").addEventListener("click", () => {
  $("menu").setAttribute("aria-expanded", document.querySelector("header").classList.toggle("open"));
});

const passkeys = passkeyUi({ app: "Gate", post: (path, body) => api(`/api/${path}`, body), klas: { ja: "primary", nee: "secondary" } });
passkeys.koppel($("pkLogin"), { klaar: async () => { $("loginForm").reset(); await start(); }, fout: (text) => { $("loginError").className = "error"; $("loginError").textContent = text; } });
$("pkButton").addEventListener("click", () => passkeys.beheer().catch((e) => { $("pkText").textContent = e.message; }));

$("loginForm").addEventListener("submit", async (event) => {
  event.preventDefault();
  const form = event.target, first = form.dataset.first === "1";
  $("loginError").textContent = "";
  if (first && form.password.value !== form.again.value) { $("loginError").textContent = "De wachtwoorden zijn niet gelijk."; return; }
  const body = { password: form.password.value };
  if (!$("codeField").hidden) { body.code = form.code.value; body.remember = form.remember.checked; }
  try { await api(first ? "/api/setup" : "/api/login", body); form.reset(); await start(); }
  catch (e) {
    if (e.data && e.data.need2fa) {
      $("codeField").hidden = false; form.code.focus();
      $("loginError").className = "help"; $("loginError").textContent = e.message; return;
    }
    $("loginError").className = "error"; $("loginError").textContent = e.message;
  }
});

$("form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const form = event.target, state = $("saved");
  const body = { acme_staging: form.acme_staging.checked };
  for (const name of ["domain", "cf_token", "server_ip", "cert_email"]) body[name] = form[name].value;
  state.className = ""; state.textContent = "Opslaan en uitlezen…";
  try {
    fill(await api("/api/settings", body));
    await load(true);
    const ok = data.complete;
    state.className = ok ? "good" : "error";
    state.textContent = ok ? "Opgeslagen. Alles is uitgelezen."
      : [data.missing.length ? `Opgeslagen. Nog invullen: ${data.missing.join(", ")}.` : "Opgeslagen.", ...data.errors].join(" ");
  } catch (e) { state.className = "error"; state.textContent = e.message; }
});

// ---------- pushmeldingen ----------
const pushState = (text, bad) => { $("pushState").textContent = text; $("pushState").className = bad ? "error" : ""; };
const keyBytes = (key) => Uint8Array.from(atob(key.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));
let subscription = null;

async function refreshPush() {
  $("pushToggle").hidden = $("pushTest").hidden = $("pushTypes").hidden = true;
  try {
    const info = await api("/api/push");
    $("pushTypes").querySelectorAll("input").forEach((box) => { box.checked = info.types[box.name]; });
    $("pushTypes").hidden = false;
    if (!window.isSecureContext) return pushState("Aanmelden vereist een https-adres, niet het IP-adres.");
    if (!("serviceWorker" in navigator) || !("PushManager" in window)) return pushState("Niet beschikbaar in deze browser. Op iPhone: voeg Gate toe aan het beginscherm en open de app daar.");
    const registration = await navigator.serviceWorker.register("/sw.js");
    subscription = await registration.pushManager.getSubscription();
    // Na bijvoorbeeld een nieuwe datamap kent de server dit apparaat niet meer.
    if (subscription) await api("/api/push/subscribe", { subscription });
  } catch { return pushState("Pushmeldingen konden niet worden geladen.", true); }
  $("pushToggle").hidden = false;
  $("pushToggle").textContent = subscription ? "Uitschakelen" : "Inschakelen";
  $("pushTest").hidden = !subscription;
  pushState(subscription ? "Ingeschakeld op dit apparaat." : "Uitgeschakeld op dit apparaat.");
}

$("pushToggle").addEventListener("click", async () => {
  try {
    if (subscription) {
      await api("/api/push/unsubscribe", { endpoint: subscription.endpoint });
      await subscription.unsubscribe();
    } else {
      // Eerst toestemming vragen: de iPhone eist dat dit direct op de tik volgt.
      if ((await Notification.requestPermission()) !== "granted") return pushState("Meldingen zijn geblokkeerd. Sta ze toe in de apparaatinstellingen.", true);
      const registration = await navigator.serviceWorker.ready;
      const { key } = await api("/api/push");
      const created = await registration.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: keyBytes(key) });
      await api("/api/push/subscribe", { subscription: created });
    }
    await refreshPush();
  } catch (e) { pushState(e.message || "Mislukt.", true); }
});
$("pushTest").addEventListener("click", async () => {
  try { await api("/api/push/test", { endpoint: subscription.endpoint }); pushState("Testmelding verstuurd."); }
  catch (e) { pushState(e.message, true); }
});
$("pushTypes").addEventListener("change", async () => {
  const types = Object.fromEntries([...$("pushTypes").querySelectorAll("input")].map((box) => [box.name, box.checked]));
  try { await api("/api/push/types", { types }); } catch (e) { pushState(e.message, true); }
});

$("passwordForm").addEventListener("submit", async (event) => {
  event.preventDefault();
  const form = event.target, state = $("passwordState");
  if (form.elements.new.value !== form.again.value) { state.className = "error"; state.textContent = "De nieuwe wachtwoorden zijn niet gelijk."; return; }
  try {
    await api("/api/password", { old: form.old.value, new: form.elements.new.value });
    form.reset(); state.className = "good"; state.textContent = "Gewijzigd.";
  } catch (e) { state.className = "error"; state.textContent = e.message; }
});
function tfaDialog({ title, ok, body, submit, cancel = "Annuleren" }) {
  $("tfaTitle").textContent = title; $("tfaOk").textContent = ok; $("tfaCancel").textContent = cancel;
  $("tfaError").textContent = "";
  $("tfaBody").replaceChildren(...body);
  $("tfaForm").onsubmit = async (event) => {
    event.preventDefault(); $("tfaError").textContent = "";
    try { await submit(); } catch (e) { $("tfaError").textContent = e.message; }
  };
  if (!$("tfaDialog").open) $("tfaDialog").showModal();
}

function field(label, name, extra = {}) {
  const input = el("input"); input.name = name; Object.assign(input, extra);
  return el("label", "", label, input);
}

function tfaRecovery(codes) {
  const list = el("div", "herstel", ...codes.map((c) => el("span", "", c)));
  $("tfaCancel").hidden = true;
  tfaDialog({ title: "Bewaar je herstelcodes", ok: "Klaar", submit: async () => { $("tfaCancel").hidden = false; $("tfaDialog").close(); await start(); },
    body: [el("p", "help", "Heb je je telefoon niet bij de hand, dan log je met een van deze codes in. Elke code werkt één keer. Bewaar ze ergens veilig, bijvoorbeeld in Notities."), list] });
}

async function tfaStart() {
  const { secret } = await api("/api/tfa/start", {});
  const uri = `otpauth://totp/Gate:gate?secret=${secret}&issuer=Gate`;
  const svg = new DOMParser().parseFromString(qrSvg(uri), "image/svg+xml").documentElement;
  const box = el("div", "qr"); box.append(document.importNode(svg, true));
  const code = field("Code uit de app", "code", { inputMode: "numeric", autocomplete: "one-time-code", placeholder: "123456" });
  tfaDialog({ title: "Tweestapsverificatie aanzetten", ok: "Aanzetten",
    body: [el("p", "help", "Scan de QR-code met je telefoon. Staat Wachtwoorden of een authenticator-app klaar, dan voegt die de code toe. Vul daarna de 6 cijfers in."), box,
      el("p", "sleutel", secret), code],
    submit: async () => { const r = await api("/api/tfa/aan", { code: code.querySelector("input").value }); tfaRecovery(r.herstel); } });
}

function tfaStop() {
  const pw = field("Wachtwoord", "password", { type: "password", autocomplete: "current-password" });
  const code = field("Code of herstelcode", "code", { autocomplete: "one-time-code" });
  tfaDialog({ title: "Tweestapsverificatie uitzetten", ok: "Uitzetten", body: [pw, code],
    submit: async () => { await api("/api/tfa/uit", { password: pw.querySelector("input").value, code: code.querySelector("input").value }); $("tfaDialog").close(); await start(); } });
}

$("tfaButton").addEventListener("click", () => (tfaOn ? tfaStop() : tfaStart().catch((e) => { $("tfaText").textContent = e.message; })));
$("tfaCancel").addEventListener("click", () => $("tfaDialog").close());
// herstelcodes niet per ongeluk met Esc wegklikken: die zijn maar één keer te zien
$("tfaDialog").addEventListener("close", () => { if ($("tfaCancel").hidden) $("tfaDialog").showModal(); });
$("logout").addEventListener("click", async () => { try { await api("/api/logout", {}); } finally { await start(); } });

$("addButton").addEventListener("click", () => askAdd());
$("stopButton").addEventListener("click", askStop);
$("resumeButton").addEventListener("click", askResume);
$("dialogForm").addEventListener("submit", runAction);
$("dialogCancel").addEventListener("click", () => $("dialog").close());
$("revokeForm").addEventListener("submit", (event) => {
  event.preventDefault();
  const email = event.target.email.value.trim();
  ask({ title: "Sessies intrekken", ok: "Intrekken", path: "revoke", body: () => ({ email }),
    text: `${email} wordt bij alle diensten achter Cloudflare Access uitgelogd.` });
});

start().catch(() => { $("login").hidden = false; $("loginError").textContent = "Gate is niet bereikbaar."; });
