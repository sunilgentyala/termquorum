# TermQuorum command line tools in a container.
#
# Meant for CI and review machines: check a command against a policy,
# validate policy files, and verify exported audit bundles offline, for
# example:
#
#   docker run --rm -v "$PWD:/work" ghcr.io/sunilgentyala/termquorum \
#     audit verify /work/audit-bundle.json --public-key <hex>
#
# The image runs as an unprivileged user and contains no keys, tokens or
# policy beyond the shipped default. The desktop app is not included.

FROM rust:1-slim-bookworm AS build
WORKDIR /src
COPY . .
# rust-toolchain.toml selects the pinned toolchain.
RUN cargo build --release --locked -p termquorum-cli -p termquorum-daemon \
 && strip target/release/termquorum target/release/termquorumd

FROM debian:bookworm-slim
LABEL org.opencontainers.image.title="TermQuorum CLI" \
      org.opencontainers.image.description="TermQuorum command line tools: policy checks and offline audit verification" \
      org.opencontainers.image.source="https://github.com/sunilgentyala/termquorum" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.authors="Sunil Gentyala"
RUN useradd --create-home --uid 10001 termquorum
COPY --from=build /src/target/release/termquorum /src/target/release/termquorumd /usr/local/bin/
COPY policies/ /usr/share/termquorum/policies/
USER termquorum
WORKDIR /home/termquorum
ENV TERMQUORUM_HOME=/home/termquorum/.termquorum \
    TERMQUORUM_NO_AUTOSTART=1
ENTRYPOINT ["termquorum"]
CMD ["--help"]
