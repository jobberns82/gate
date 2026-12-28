// Eén manier om een wijziging uit te voeren, voor de pagina's en voor de bevestigingsvensters.
import { h, api, button, check, dialog, toast } from "./core.js";
import { load } from "./store.js";

const MARKS = { ok: "ok", failed: "bad", undone: "warn", skipped: "warn", warn: "note" };
export const stepList = (steps) => h("ul", { class: "steps" }, steps.map((s) => h("li", { class: MARKS[s.state] }, s.text)));

// Naar een pagina, ook als die al open staat: dan opnieuw tekenen.
export const go = (hash) => { if (location.hash === hash) window.dispatchEvent(new Event("hashchange")); else location.hash = hash; };

let result = null;  // de uitkomst die op de volgende pagina bovenaan komt
export const takeResult = () => { const now = result; result = null; return now; };

// Voert uit, toont de stappen en vraagt zo nodig om de extra bevestiging voor openzetten.
export function runner({ path, label, title, body, kind = "primary", done }) {
  let busy = false;
  const open = h("input", { type: "checkbox" });
  const openField = check("Doorgaan zonder volledige toegangscontrole", open, "danger");
  const steps = h("div", { "aria-live": "polite" }), error = h("p", { class: "small error", role: "alert" });
  openField.hidden = true;
  const submit = h("button", { type: "submit", class: `btn ${kind}` }, label);
  const run = async (event) => {
    event?.preventDefault();
    if (busy) return;
    busy = true; submit.disabled = true; submit.textContent = "Bezig…"; error.textContent = ""; steps.replaceChildren();
    let outcome = null;
    try {
      outcome = await api(`/api/actions/${path}`, { ...body(), allow_open: !openField.hidden && open.checked });
      if (outcome.needs_open) openField.hidden = false;
      if (!outcome.ok) { steps.replaceChildren(stepList(outcome.steps)); error.textContent = outcome.error || "Mislukt."; }
    } catch (e) {
      error.textContent = e.status ? e.message : "Geen antwoord van Gate. Controleer in het logboek of de wijziging is uitgevoerd.";
    }
    const here = submit.isConnected;
    busy = false; submit.disabled = false; submit.textContent = label;
    if (!outcome?.ok && !here) toast(`${title}: ${error.textContent}`, "error");  // de pagina is intussen verlaten
    await load(true);
    if (outcome?.ok) {
      if (here) { result = { title, steps: outcome.steps }; done(); } else toast(`${title}: gelukt.`);
    }
  };
  // Een andere invoer vraagt opnieuw om die bevestiging.
  const reset = () => { open.checked = false; openField.hidden = true; };
  return { run, reset, submit, busy: () => busy, feedback: [openField, steps, error] };
}

// Kort bevestigingsvenster. Met confirm moet de naam worden overgetypt.
export function confirmAction({ title, text, label, path, body, confirm = "", extra = null, kind = "danger", done }) {
  const typed = h("input", { name: "confirm", autocapitalize: "none", autocomplete: "off", spellcheck: "false" });
  const act = runner({ path, label, title, kind, body: () => ({ ...body(), ...(confirm ? { confirm: typed.value } : {}) }),
    done: () => { box.close(); done(); } });
  const box = dialog(title, h("form", { class: "stack", onsubmit: act.run }, h("p", { class: "soft" }, text), extra,
    confirm ? h("label", { class: "field" }, h("span", {}, "Typ ter bevestiging ", h("b", {}, confirm)), typed) : null,
    act.feedback,
    h("div", { class: "actions" }, button("Annuleren", () => { if (!act.busy()) box.close(); }), act.submit)), { lock: act.busy });
}
