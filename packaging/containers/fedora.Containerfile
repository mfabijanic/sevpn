# Build environment for the RPM: scripts/build-rpm.sh
ARG FEDORA=latest
FROM registry.fedoraproject.org/fedora:${FEDORA}
RUN dnf -y install --setopt=install_weak_deps=False \
        rust cargo gcc pkgconf-pkg-config gtk4-devel libadwaita-devel \
    && dnf clean all
RUN cargo install --locked --root /usr/local cargo-generate-rpm \
    && rm -rf /root/.cargo/registry
WORKDIR /src
