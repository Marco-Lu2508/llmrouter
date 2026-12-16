//! Admin-Bereich (Gegenstücke zu den Admin-Tests aus tests/test_app.py, test_billing_sync.py, test_direct_sync.py).
//! Alles über den echten Login: erster Signup = Admin, zweiter = normaler Nutzer (wie die Python-Fixtures).
//! Alle Tests teilen eine Temp-DB und prozessweite Caches → serialisiert über `fix::serial()`.
mod common;
#[path = "proxy/fix.rs"]
mod fix;
#[path = "admin/h.rs"]
mod h;
#[path = "admin/setup.rs"]
mod setup;
#[path = "admin/prov.rs"]
mod prov;
#[path = "admin/users.rs"]
mod users;
#[path = "admin/render.rs"]
mod render;
