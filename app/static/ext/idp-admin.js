//! Vorlage-Auswahl im Dialog „Neuer Anbieter": hält die versteckten kind/preset-Felder und den Hinweis synchron.
(function () {
  var sel = document.querySelector("[data-presets]");
  if (!sel) return;
  var kindF = document.querySelector("[data-preset-kind]");
  var presetF = document.querySelector("[data-preset-name]");
  var hint = document.querySelector("[data-preset-hint]");
  function sync() {
    var opt = sel.options[sel.selectedIndex];
    if (!opt) return;
    var parts = opt.value.split("|");
    if (kindF) kindF.value = parts[0] || opt.dataset.kind || "oidc";
    if (presetF) presetF.value = parts[1] || "";
    if (hint) hint.textContent = opt.textContent.trim();
  }
  sel.addEventListener("change", sync);
  sync();
})();
