# ── Étape 1 : compilation — binaire STATIQUE (musl) ──
# Pas de target-cpu=native : une image publique doit tourner sur tout CPU.
FROM rust:1-slim AS build
RUN apt-get update \
 && apt-get install -y --no-install-recommends musl-tools \
 && rm -rf /var/lib/apt/lists/* \
 && rustup target add x86_64-unknown-linux-musl
WORKDIR /app
COPY Cargo.toml Cargo.lock build.rs ./
COPY src ./src
COPY templates ./templates
COPY static ./static
RUN cargo build --release --target x86_64-unknown-linux-musl

# ── Étape 2 : image finale ≈ 15 Mo ──
# Tout (pages, CSS, SQLite) est DÉJÀ dans le binaire : rien d'autre à embarquer.
FROM alpine:3.20
RUN mkdir -p /data && chown -R 65534:65534 /data
COPY --from=build /app/target/x86_64-unknown-linux-musl/release/mon-site \
     /usr/local/bin/mon-site
USER 65534:65534
ENV SITE_DB=/data/site.db \
    SITE_BIND=0.0.0.0:8080
VOLUME /data
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD wget -q -O /dev/null http://127.0.0.1:8080/ || exit 1
ENTRYPOINT ["/usr/local/bin/mon-site"]
