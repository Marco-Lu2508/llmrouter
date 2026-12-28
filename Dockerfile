# LLM Router (Rust) – Multi-Stage: Build (rust:slim) → Runtime (distroless/cc, nur das Binary).
# Templates + Static sind per rust-embed im Binary; zur Laufzeit liegt nur /data auf Platte.

# ---- Build-Stage ----------------------------------------------------------------------------------------------
FROM rust:1.100-slim-trixie@sha256:ad7ede69a91f2774ba938f9beeb7971568f056854f269b7be7b27cfb4d72062e AS build
# cmake/g++: aws-lc-sys (rustls), rusqlite "bundled" baut SQLite mit cc
RUN apt-get update \
 && apt-get install -y --no-install-recommends build-essential cmake pkg-config \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /src
ENV CARGO_PROFILE_RELEASE_STRIP=symbols CARGO_TERM_COLOR=never

# 1) Dependency-Layer: nur Manifest + Lock + Dummy-Quellen → ändert sich nur bei Cargo.toml/Cargo.lock
COPY Cargo.toml Cargo.lock build.rs ./
RUN mkdir -p src app/static app/templates \
 && echo '' > src/lib.rs && echo 'fn main() {}' > src/main.rs
RUN cargo build --release --locked

# 2) Echter Code (Templates/Static werden eingebettet → brauchen app/static + app/templates)
COPY src ./src
COPY app/static ./app/static
COPY app/templates ./app/templates
# Dummy-Artefakte des eigenen Crates verwerfen + mtime erneuern, sonst hält Cargo den Dummy für aktuell
RUN rm -rf target/release/.fingerprint/llmrouter-* target/release/deps/llmrouter-* target/release/deps/libllmrouter-* \
    target/release/build/llmrouter-* target/release/llmrouter target/release/llmrouter.d \
 && touch src/lib.rs src/main.rs build.rs
RUN cargo build --release --locked \
 && install -D target/release/llmrouter /out/llmrouter \
 && mkdir -p /out/data && : > /out/data/.keep

# ---- Runtime-Stage --------------------------------------------------------------------------------------------
# distroless/cc (Debian 13): glibc, libgcc, ca-certificates, tzdata, keine Shell. Passt zur Build-glibc (trixie).
FROM gcr.io/distroless/cc-debian13@sha256:d3060f1f46d2e4b2e11b5dfc1244df4402ec9f3e3cc2ecca5eae6bd1ee76890a
ENV TZ=Europe/Berlin \
    LR_DB_PATH=/data/llmrouter.db
# uid 10001 (wie das Python-Image, `lr`); /data gehört ihm auch ohne Bind-Mount
COPY --from=build /out/llmrouter /usr/local/bin/llmrouter
COPY --from=build --chown=10001:10001 /out/data /data
USER 10001:10001
WORKDIR /data
VOLUME /data
EXPOSE 8000

# Healthcheck über das Binary selbst (kein curl/python): GET http://127.0.0.1:${LR_PORT:-8000}/health
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD ["/usr/local/bin/llmrouter", "health"]

ENTRYPOINT ["/usr/local/bin/llmrouter"]
CMD ["serve"]
