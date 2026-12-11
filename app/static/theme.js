(() => {
  const NAMES = { auto: "Automatisch", light: "Licht", dark: "Donker" };
  const read = () => { try { const v = localStorage.getItem("gate_thema"); return v === "light" || v === "auto" ? v : "dark"; } catch { return "dark"; } };
  const apply = (value) => {
    if (value === "auto") document.documentElement.removeAttribute("data-theme");
    else document.documentElement.setAttribute("data-theme", value);
    document.querySelectorAll("#theme [data-theme-value]").forEach((b) => {
      b.classList.toggle("on", b.dataset.themeValue === value);
      b.setAttribute("aria-pressed", String(b.dataset.themeValue === value));
    });
  };
  apply(read());
  document.addEventListener("DOMContentLoaded", () => {
    apply(read());
    document.querySelectorAll("#theme [data-theme-value]").forEach((b) => {
      b.title = NAMES[b.dataset.themeValue];
      b.addEventListener("click", () => {
        try { localStorage.setItem("gate_thema", b.dataset.themeValue); } catch { /* alleen voor deze keer */ }
        apply(b.dataset.themeValue);
      });
    });
  });
})();
