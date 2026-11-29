(() => {
  const read = () => { try { return localStorage.getItem("gate_thema") || "auto"; } catch { return "auto"; } };
  const apply = (value) => {
    if (value === "auto") document.documentElement.removeAttribute("data-theme");
    else document.documentElement.setAttribute("data-theme", value);
    document.querySelectorAll("[data-theme-choice]").forEach((b) => {
      b.classList.toggle("on", b.dataset.themeChoice === value);
      b.setAttribute("aria-pressed", b.dataset.themeChoice === value);
    });
  };
  apply(read());
  document.addEventListener("DOMContentLoaded", () => {
    apply(read());
    document.querySelectorAll("[data-theme-choice]").forEach((b) => b.addEventListener("click", () => {
      try { localStorage.setItem("gate_thema", b.dataset.themeChoice); } catch { /* alleen voor deze keer */ }
      apply(b.dataset.themeChoice);
    }));
  });
})();
