/* Minimaler Sprach-Helfer für clientseitige Komponenten (Tooltips, Command-Palette).
 * Die eigentliche DE/EN-Übersetzung passiert serverseitig in Rust/MiniJinja über /lang/{de|en} + Cookie lr_lang. */
(() => {
  "use strict";
  const lang = (document.documentElement.lang || "de").toLowerCase().startsWith("en") ? "en" : "de";
  window.LR_LANG = lang;
  window.LR_TR = (de, en) => (lang === "en" ? en : de);
  window.lrLang = () => lang;
})();
