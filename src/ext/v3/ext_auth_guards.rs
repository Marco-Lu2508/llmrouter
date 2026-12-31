//! XML-XXE-Guardrail für SAML 2.0 & SEPA camt.053.
//!
//! Die Garantie kommt vom Parser, nicht vom Substring-Check: `parse_xml` parst mit
//! `roxmltree::ParsingOptions { allow_dtd: false, .. }` – eine DTD/ENTITY (XXE, Billion Laughs) wird
//! vom Parser selbst abgelehnt, unabhängig davon, wie das Dokument gebaut ist. Der Substring-Check
//! in `saml_xml_safe` bleibt als billige erste Schicht (Größenlimit + offensichtliche DOCTYPEs).

/// Parst XML mit Parser-Garantie gegen XXE: DTD ist verboten (`allow_dtd: false` explizit gesetzt,
/// falls eine künftige roxmltree-Version ihren Default ändert). Jede XML-Analyse in den Identity-Dateien
/// läuft über diese eine Stelle.
pub fn parse_xml(xml: &str) -> Result<roxmltree::Document<'_>, roxmltree::Error> {
    roxmltree::Document::parse_with_options(
        xml,
        roxmltree::ParsingOptions { allow_dtd: false, ..Default::default() },
    )
}

/// Lehnt XML mit potenzieller XXE-/Billion-Laughs-Payload sofort ab (erste, billige Schicht).
/// Prüft gezielt DTD-/ENTITY-Deklarationen (blockiert nicht das normale Wort „System " in Texten/Verwendungszwecken!).
pub fn saml_xml_safe(xml: &str) -> Result<(), &'static str> {
    if xml.len() > 256 * 1024 {
        return Err("SAML XML zu groß");
    }
    let up = xml.to_ascii_uppercase();
    if up.contains("<!DOCTYPE") || up.contains("<!ENTITY") {
        return Err("XML mit DTD/ENTITY ist aus Sicherheitsgründen verboten");
    }
    Ok(())
}
