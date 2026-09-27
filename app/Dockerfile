# Build from the workspace root: docker build -f app/Dockerfile .
FROM rust:1.97.1-bookworm AS build
RUN cargo install dioxus-cli --version 0.7.10 --locked
RUN curl -fsSL https://bun.sh/install | bash
ENV PATH="/root/.bun/bin:${PATH}"
WORKDIR /app
COPY . .
RUN rustup target add wasm32-unknown-unknown
WORKDIR /app/app
RUN bun install --frozen-lockfile
RUN bun run styles
RUN dx build --release --platform web

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y ca-certificates && rm -rf /var/lib/apt/lists/* && useradd --system --uid 10001 app
WORKDIR /app
COPY --from=build /app/target/dx/enveil-server/release/web/ /app/
USER app
ENV IP=0.0.0.0
ENV PORT=8080
EXPOSE 8080
CMD ["./server"]
