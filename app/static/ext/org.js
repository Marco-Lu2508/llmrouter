// /admin/org: „zuletzt gelieferte Gruppen“ ins Zuordnungs-Formular übernehmen (CSP-konform, kein Inline-JS).
(() => {
  const D = document;
  D.addEventListener("click", (e) => {
    const b = e.target.closest("[data-group-fill]");
    if (!b) return;
    e.preventDefault();
    const target = D.getElementById(b.dataset.groupFillTarget || "map-group");
    if (target) {
      target.value = b.dataset.groupFill || "";
      target.focus();
      target.setSelectionRange(target.value.length, target.value.length);
    }
    const idp = D.getElementById("map-idp");
    if (idp && b.dataset.idp) idp.value = b.dataset.idp;
  });
})();
