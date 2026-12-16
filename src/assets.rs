//! Eingebettete Dateien: Templates (app/templates) und Static (app/static). Pfade relativ zum Crate-Root.
use rust_embed::RustEmbed;

#[derive(RustEmbed)]
#[folder = "app/static"]
pub struct Static;

#[derive(RustEmbed)]
#[folder = "app/templates"]
pub struct Templates;

/// Cache-Buster für Static-Dateien: `/static/<pfad>?v=<Inhalts-Hash>`. Ändert sich eine Datei, ändert sich die URL –
/// Browser holen sie sofort neu (die Dateien werden 7 Tage gecacht; eine feste Versionsnummer wurde nie hochgezählt).
pub fn asset_url(path: &str) -> String {
    static CACHE: std::sync::LazyLock<parking_lot::Mutex<std::collections::HashMap<String, String>>> = std::sync::LazyLock::new(Default::default);
    if let Some(u) = CACHE.lock().get(path) {
        return u.clone();
    }
    let u = match Static::get(path) {
        Some(f) => format!("/static/{path}?v={}", &hex::encode(f.metadata.sha256_hash())[..10]),
        None => format!("/static/{path}"),
    };
    CACHE.lock().insert(path.to_string(), u.clone());
    u
}
