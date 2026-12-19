# Packages a prebuilt `dx bundle --web --release` (see .github/workflows/image.yml);
# nothing compiles here, so the image build takes seconds. Build context is the workspace root:
#   docker build -f app/Dockerfile .
# Migrations and docs are embedded in the server binary at compile time.
# trixie, not bookworm: the binary needs a glibc at least as new as the build
# machine's (bookworm's 2.36 fails with GLIBC_2.38).
FROM debian:trixie-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* && useradd --system --uid 10001 app
WORKDIR /app
COPY target/dx/enveil-server/release/web/ /app/
COPY LICENSE THIRD_PARTY_NOTICES.md /usr/share/doc/enveil/
USER app
ENV IP=0.0.0.0
ENV PORT=8080
EXPOSE 8080
CMD ["./server"]
