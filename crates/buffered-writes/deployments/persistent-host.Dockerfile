# Versions: software-versions.json; details in software-version-consumers.md.
ARG RUST_IMAGE=docker.io/library/rust:1.101.0-bookworm@sha256:2c873f08f668851095c2df73442a1a3097ba696d5a3ad46b05b52b69cf6b2e19
ARG RUNTIME_IMAGE=docker.io/library/debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c
FROM ${RUST_IMAGE} AS build
ARG RUST_VERSION=1.101.0
RUN rustup toolchain install "${RUST_VERSION}" --profile minimal && rustup default "${RUST_VERSION}"
COPY --chmod=755 scripts/install-mold.sh /usr/local/bin/install-mold.sh
RUN /usr/local/bin/install-mold.sh
ENV RUSTFLAGS="-C link-arg=-B/opt/aux-mold-3.1.0/libexec/mold -C link-arg=-fuse-ld=bfd"
ENV LDFLAGS="-B/opt/aux-mold-3.1.0/libexec/mold"
ENV CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=/opt/aux-mold-3.1.0/bin/mold-cc
ENV CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=/opt/aux-mold-3.1.0/bin/mold-cc
WORKDIR /src
COPY Cargo.toml Cargo.lock README.md ./
COPY crates/ ./crates/
RUN cargo build --locked --release -p buffered-writes --example persistent-host

FROM ${RUNTIME_IMAGE}
COPY --from=build /src/target/release/examples/persistent-host /usr/local/bin/persistent-host
USER 65532:65532
ENV BUFFERED_WRITES_SHUTDOWN_GRACE_MS=10000
STOPSIGNAL SIGTERM
ENTRYPOINT ["/usr/local/bin/persistent-host"]
