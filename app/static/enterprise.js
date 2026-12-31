// Interaktive CRUD-Steuerung für /admin/enterprise (strenge CSP, kein Inline-JS).
(() => {
  "use strict";
  const D = document;
  const csrf = () => (typeof window.lrCSRF === "function" ? window.lrCSRF() : (D.querySelector('meta[name="csrf"]')?.content || ""));
  const statusEl = D.getElementById("ent-status");
  const showMsg = (txt, bad) => {
    if (!statusEl) return;
    statusEl.hidden = false;
    statusEl.className = "flash " + (bad ? "bad" : "ok") + " mt-12";
    statusEl.textContent = txt;
    if (bad) statusEl.scrollIntoView({ block: "nearest" });
  };
  // Fehler kommen als {"error": "Text"} oder {"error": {"message": "Text"}}
  const errText = (data, res) => {
    const e = data && data.error;
    return (typeof e === "string" ? e : e && typeof e.message === "string" ? e.message : "") || "HTTP " + res.status;
  };
  const splitList = (s) => String(s || "").split(/[,\n]+/).map((x) => x.trim()).filter(Boolean);

  D.querySelectorAll("form[data-ent-api]").forEach((form) => {
    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      const url = form.dataset.entApi;
      const fd = new FormData(form);
      const body = {};
      fd.forEach((val, key) => {
        if (key === "csrf") return;
        const el = form.elements[key];
        const raw = String(val).trim();
        // Leere optionale Zahl: weglassen (Backend nimmt seinen Default) statt Number("") === 0 zu senden.
        // `required` bleibt der Browser-Validierung überlassen; Backend prüft Pflichtfelder weiter.
        if (el && el.dataset && el.dataset.type === "num") {
          if (raw === "") return;
          body[key] = Number(raw);
        }
        else if (el && el.dataset && el.dataset.type === "list") body[key] = splitList(val);
        else body[key] = raw;
      });
      const btn = form.querySelector('button[type="submit"]');
      if (btn) btn.disabled = true;
      try {
        const res = await fetch(url, {
          method: "POST",
          headers: { "content-type": "application/json", "x-csrf-token": csrf() },
          body: JSON.stringify(body),
        });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) {
          showMsg(errText(data, res), true);
          return;
        }
        window.location.reload();
      } catch (err) {
        showMsg(String(err || "Network error"), true);
      } finally {
        if (btn) btn.disabled = false;
      }
    });
  });

  D.querySelectorAll("button[data-ent-test]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const url = btn.dataset.entTest;
      btn.disabled = true;
      try {
        const res = await fetch(url, {
          method: "POST",
          headers: { "x-csrf-token": csrf() },
        });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) {
          showMsg(errText(data, res), true);
        } else {
          showMsg(window.LR_TR ? window.LR_TR("Test erfolgreich", "Test successful") : "Test erfolgreich", false);
        }
      } catch (err) {
        showMsg(String(err || "Network error"), true);
      } finally {
        btn.disabled = false;
      }
    });
  });

  D.querySelectorAll("button[data-ent-del]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const url = btn.dataset.entDel;
      const msg = btn.dataset.confirm || (window.LR_TR ? window.LR_TR("Eintrag wirklich löschen?", "Really delete this entry?") : "Eintrag wirklich löschen?");
      if (!await window.lrConfirm(msg, { danger: true, ok: btn.textContent.trim() })) return;
      btn.disabled = true;
      try {
        const res = await fetch(url, {
          method: "DELETE",
          headers: { "x-csrf-token": csrf() },
        });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) {
          showMsg(errText(data, res), true);
          btn.disabled = false;
          return;
        }
        window.location.reload();
      } catch (err) {
        showMsg(String(err || "Network error"), true);
        btn.disabled = false;
      }
    });
  });
})();
