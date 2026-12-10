# Build environment for the .deb: scripts/build-deb.sh
ARG UBUNTU=26.04
FROM docker.io/library/ubuntu:${UBUNTU}
RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        ca-certificates cargo rustc gcc libc6-dev pkg-config dpkg-dev \
        libgtk-4-dev libadwaita-1-dev \
    && rm -rf /var/lib/apt/lists/*
RUN cargo install --locked --root /usr/local cargo-deb \
    && rm -rf /root/.cargo/registry
WORKDIR /src
