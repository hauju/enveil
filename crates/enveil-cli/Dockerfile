# The CLI as an image, for a Kubernetes CronJob running `enveil k8s-sync`
# (see deploy/kubernetes/). Build context is the workspace root:
#   docker build --platform linux/amd64 -f crates/enveil-cli/Dockerfile \
#     -t <registry>/enveil-cli:<tag> .
# Unlike app/Dockerfile this compiles: the CLI alone builds in a few minutes
# natively (much longer under emulation on an arm64 Mac), and the server
# bundle's CI is not involved.
FROM rust:1.97.1-trixie AS build
WORKDIR /src
COPY . .
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked -p enveil-cli \
    && cp target/release/enveil /enveil

# The same base as the server image: the binary is linked against trixie's glibc.
FROM debian:trixie-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* && useradd --system --uid 10001 enveil
COPY --from=build /enveil /usr/local/bin/enveil
COPY LICENSE THIRD_PARTY_NOTICES.md /usr/share/doc/enveil/
# Numeric, so a pod's `runAsNonRoot` can check it.
USER 10001
ENTRYPOINT ["enveil"]
