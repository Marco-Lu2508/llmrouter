//! XML-XXE-Guardrail für SAML 2.0 & SEPA camt.053.

/// Lehnt XML mit potenzieller XXE-/Billion-Laughs-Payload sofort ab.
/// Prüft gezielt DTD-/ENTITY-Deklarationen (blockiert nicht das normale Wort „System “ in Texten/Verwendungszwecken!).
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
