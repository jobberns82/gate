// Vóór het tekenen, zodat er geen flits is. Zonder keuze: donker.
(function () {
  let choice = "dark";
  try { const saved = localStorage.getItem("gate_thema"); if (saved === "light" || saved === "auto") choice = saved; } catch (e) { /* geen opslag */ }
  const media = matchMedia("(prefers-color-scheme: dark)");
  const apply = () => {
    document.documentElement.dataset.theme = choice === "auto" ? (media.matches ? "dark" : "light") : choice;
    document.documentElement.dataset.choice = choice;
  };
  media.addEventListener("change", apply);
  window.setTheme = (value) => {
    choice = value;
    try { localStorage.setItem("gate_thema", value); } catch (e) { /* alleen voor deze keer */ }
    apply();
  };
  apply();
})();
