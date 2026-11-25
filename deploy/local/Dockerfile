FROM rust:1.100.0-bookworm@sha256:1b9dc70890ec494e466c87f5ad41ad544bfb30ea6acc99a3e068c47a4ae3f23e AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY conformance ./conformance
ARG BINARY
RUN --mount=type=cache,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,target=/src/target,sharing=locked \
    CARGO_PROFILE_DEV_DEBUG=0 cargo build --locked --bin "$BINARY" && install "target/debug/$BINARY" /usr/local/bin/test-peer

FROM rust:1.100.0-bookworm@sha256:1b9dc70890ec494e466c87f5ad41ad544bfb30ea6acc99a3e068c47a4ae3f23e
COPY --from=build /usr/local/bin/test-peer /usr/local/bin/test-peer
ENTRYPOINT ["/usr/local/bin/test-peer"]
