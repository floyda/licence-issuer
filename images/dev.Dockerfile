ARG AIRLOCK_BASE
FROM ${AIRLOCK_BASE}
# Add RUN lines that install what the project needs. Put programs in /usr/local/bin: ENV lines do not reach a
# sandbox. There is no build context, so nothing can be copied in from the repository. Leave /opt/airlock alone.
RUN apt-get update \
 && apt-get install -y --no-install-recommends build-essential pkg-config \
 && rm -rf /var/lib/apt/lists/*
RUN curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs -o /tmp/rustup-init.sh \
 && RUSTUP_HOME=/usr/local/rustup CARGO_HOME=/usr/local/cargo sh /tmp/rustup-init.sh -y \
      --default-toolchain 1.100.1 --profile minimal --component rustfmt --component clippy --no-modify-path \
 && rm /tmp/rustup-init.sh \
 && for t in cargo rustc rustdoc rustfmt cargo-fmt cargo-clippy clippy-driver; do ln -s /usr/local/rustup/toolchains/1.100.1-*/bin/$t /usr/local/bin/$t; done \
 && chmod -R a+rX /usr/local/rustup
RUN cargo --version && rustc --version && cargo fmt --version && cargo clippy --version
