//! Fees-Tests (ent-fees): Gebühren für Hosted-/Server-Tools exakt nach Tabelle buchen.
//! Nur Fake-Upstreams auf 127.0.0.1. Jede Gebühr gegen die offizielle Preisseite geprüft
//! (s. `src/core/fees.rs`). Basis-Preise in den Fixtures: OpenAI-Route $8/$40 pro MTok
//! (6000 in + 500 out = 0,048 + 0,020 = 0,068), Anthropic-Route $5/$25 pro MTok
//! (1000 in + 500 out = 0,005 + 0,0125 = 0,0175).
#![allow(dead_code)]

#[path = "common/mod.rs"]
mod common;
#[path = "fees/fake.rs"]
mod fake;
#[path = "fees/env.rs"]
mod env;
#[path = "fees/openai.rs"]
mod openai;
#[path = "fees/anthropic.rs"]
mod anthropic;
#[path = "fees/review.rs"]
mod review;
