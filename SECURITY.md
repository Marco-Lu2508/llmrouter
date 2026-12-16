# Sicherheit

## Lücken melden

Bitte Sicherheitslücken **nicht** als öffentliches Issue melden, sondern vertraulich über die Security-Advisories
des Repositories („Report a vulnerability“). Wir antworten innerhalb weniger Tage und veröffentlichen einen Fix
zusammen mit einem Advisory.

## Betriebshinweise

- `LR_SECRET_KEY` geheim halten und sichern – er schützt Sessions, API-Key-Hashes und alle gespeicherten Geheimnisse.
- Den Router nur hinter einem Reverse Proxy mit TLS betreiben (`LR_SECURE_COOKIES=1`) und `LR_PROXY_SECRET` setzen.
- Registrierung (*Admin → Einstellungen*) schließen, wenn nicht jeder einen Account anlegen soll. Im Firmennetz
  zusätzlich *Nur für angemeldete Nutzer* einschalten: Katalog, Rankings, Statistiken und Doku sind dann erst nach
  dem Login sichtbar (die API mit Bearer-Key bleibt erreichbar).
- Abmelden widerruft die Session serverseitig; *Überall abmelden* bzw. ein Passwortwechsel beendet alle Sessions.
  Neue Passwörter brauchen mindestens 10 Zeichen, offensichtliche Passwörter werden abgelehnt.
- Mit SSO: Passwort-Login für Nicht-Admins abschalten, `link_by_email` nur aktivieren, wenn der Anbieter verifizierte
  E-Mail-Adressen liefert, und bei LDAP ausschließlich `ldaps://` oder StartTLS verwenden.
- Abteilungs-Admins sehen nur ihre Abteilung; die Einzelauswertung pro Person lässt sich zentral abschalten.
  Im Datenschutz-Modus zeigen Abteilungen unter der Mindestgröße (Standard 3 Personen) keine Zahlen.
- URLs aus Anbieter-Antworten (Bild-/Video-Ergebnisse, Icons) lädt der Router nur von öffentlichen `https`-Zielen:
  private, Loopback- und Link-Local-Adressen werden nach der DNS-Auflösung abgelehnt, auch nach Weiterleitungen.
  Eigene Server im Heimnetz gezielt mit `LR_FETCH_ALLOW_HOSTS` freigeben.
- Admin-konfigurierte Ziele (Anbieter-Base-URLs, Identitätsanbieter, MCP-Server) dürfen bewusst im internen Netz
  liegen – Admin-Rechte entsprechen deshalb Netzwerkzugriff aus dem Router heraus.
- Gruppen-Zuordnungen auf Admin/Finanzen gelten nur für den Identitätsanbieter, für den sie angelegt wurden.

## Eingebaute Garantien

- **Datenresidenz fail-closed:** Eine Geo-Pflicht („nur EU“) wird nur von Anbietern erfüllt, deren Geo
  bekannt und gleich ist – unbekannte Geo, `global` und andere Jurisdiktionen (z. B. UK) erfüllen sie nie.
  Widersprechen sich Pflichten (Key/Nutzer/Abteilung/global), erfüllt sie kein Anbieter: Der Request endet
  mit `404`/`no_endpoints`, statt still in eine andere Region zu laufen. Client-Wünsche
  (`provider.data_residency`, Suffix `:eu`) dürfen Pflichten nur verschärfen.
- **Geo-Host nur über nachgewiesenen Proxy:** `X-Forwarded-Host` wird nur ausgewertet, wenn der Request
  über den eigenen Reverse Proxy kommt (Header `X-LR-Proxy` mit `LR_PROXY_SECRET`, konstantzeitlich
  verglichen) – sonst zählt nur der `Host`-Header der direkten Verbindung. Fälschen lässt sich ein
  Geo-Host von außen nicht. `X-Real-IP` wird entsprechend nur vom nachgewiesenen Proxy vertraut.
- **Ownership für Background-Jobs und Dateien:** Background-Responses (Abrufen, Fortsetzen, Abbrechen)
  gehören nur dem Ersteller – fremde IDs geben `404`, unabhängig von der Route. Hochgeladene Dateien
  (`files`) sind je Nutzer abgegrenzt (Abruf/Inhalt/Referenz nur mit eigener `user_id`); fremde oder
  unbekannte `file_id`s werden abgewiesen, Router-eigene IDs müssen in der Router-DB existieren.
- **Gebühren nur aus der Anbieter-Antwort:** Tool-Gebühren werden aus Usage/Output-Items des Anbieters
  gezählt, nie aus dem Request. Familien ohne belegte Sätze (Bedrock, Azure-Foundry-Gebühren-Tools,
  fremde Anthropic-kompatible Anbieter, OpenRouter) erhalten für gebührenpflichtige Server-Tools ein
  `400` mit Feldname, statt zu schätzen – der Betreiber zahlt nie mehr an den Anbieter, als dem Nutzer
  berechnet wird. Background-Jobs werden terminal genau einmal gebucht (atomarer Claim, auch über
  Neustarts hinweg).
