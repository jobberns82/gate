(() => {
  const ORDER = ["dark", "light", "auto"];
  const NAMES = { dark: "Donker", light: "Licht", auto: "Automatisch" };
  const ICONS = {
    dark: '<path d="M20 14.500A8 8 0 1 1 9.500 4a6.500 6.500 0 0 0 10.500 10.500z"/>',
    light: '<circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M2 12h2M20 12h2M4.900 4.900l1.400 1.400M17.700 17.700l1.400 1.400M4.900 19.100l1.400-1.400M17.700 6.300l1.400-1.400"/>',
    auto: '<circle cx="12" cy="12" r="8"/><path d="M12 4a8 8 0 0 1 0 16z" fill="currentColor"/>',
  };
  const read = () => { try { return localStorage.getItem("gate_thema") || "dark"; } catch { return "dark"; } };
  const apply = (value) => {
    if (value === "auto") document.documentElement.removeAttribute("data-theme");
    else document.documentElement.setAttribute("data-theme", value);
    const button = document.getElementById("theme");
    if (!button) return;
    button.innerHTML = `<svg viewBox="0 0 24 24" aria-hidden="true">${ICONS[value]}</svg>`;
    button.title = `Weergave: ${NAMES[value]}`;
    button.setAttribute("aria-label", button.title);
  };
  apply(read());
  document.addEventListener("DOMContentLoaded", () => {
    apply(read());
    document.getElementById("theme").addEventListener("click", () => {
      const next = ORDER[(ORDER.indexOf(read()) + 1) % ORDER.length];
      try { localStorage.setItem("gate_thema", next); } catch { /* alleen voor deze keer */ }
      apply(next);
    });
  });
})();
