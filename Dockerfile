# syntax=docker/dockerfile:1
#
# certferry container image on Python (asksven mirror of Chainguard Python).
#
#   docker build -t certferry .                         # hardened distroless runtime (default)
#   docker build -t certferry:dev --target runtime-dev .  # simpler, larger, has apk + shells
#
# Layout (both targets):
#   /app/venv                 application virtualenv, owned by root, read-only at runtime
#   /usr/bin/kubectl          static kubectl copied from the official registry.k8s.io/kubectl image
#   /usr/bin/ssh, scp         OpenSSH client from Wolfi
#   /etc/certferry/           mount point for certferry.yaml (read-only)
#   /home/nonroot/.ssh/       mount point for id_*, known_hosts, config (read-only)
#   /home/nonroot/.kube/      mount point for kubeconfig (read-only; not needed in-cluster)
#   /tmp                      the ONLY path that must be writable (tmpfs / emptyDir):
#                             scp staging files and the kubectl discovery cache
#
# Pin the bases by digest in production, and keep python and python-dev on the same
# release (the build fails if their Python minor versions differ).

ARG PYTHON_IMAGE=docker.io/asksven/python:v3.15.3@sha256:b91f343e7b7d70766c787f70eec6c569cbe41113381e04fe40477ed2afd86632
ARG PYTHON_DEV_IMAGE=docker.io/asksven/python-dev:v3.15.3@sha256:debc96cee31cdff9b5b26fb8cc95c5bf7ebcd3ed13ec8f4f04d010ade64ef4e6
# kubectl: official Kubernetes SIG Release image. Pinned to the latest stable
# release because older kubectl tags are built with EOL Go toolchains / older
# golang.org/x/net that trip the trivy CRITICAL+HIGH gate (v1.32.7 = 45 findings,
# v1.34.13 = 11). v1.38.0 leaves only two x/net HIGHs, scoped and time-boxed in
# .trivyignore (certferry only issues GETs against the in-cluster API server).
ARG KUBECTL_IMAGE=registry.k8s.io/kubectl:v1.38.0@sha256:7e9c684fa950b451d3e0a1a70f58ed5896873280819abdf83987bddbac65e9c5
# Pin the exact uv version + digest: a floating minor tag (uv:0.13) never offers
# upgrades to Renovate, so uv bumps were silently undetected.
ARG UV_IMAGE=ghcr.io/astral-sh/uv:0.13.16@sha256:492bbd8e3e2c99944a4c1d7b27710e89394d969552b744997797029223094c09

FROM ${UV_IMAGE} AS uv
FROM ${KUBECTL_IMAGE} AS kubectl
FROM ${PYTHON_IMAGE} AS base

# ---------------------------------------------------------------------------------------------
# 1. Build the virtualenv in the -dev image (has uv/pip, a shell and apk).
# ---------------------------------------------------------------------------------------------
FROM ${PYTHON_DEV_IMAGE} AS build
USER root
COPY --from=uv /uv /usr/local/bin/uv

# Use the image's interpreter (never download one), copy instead of hardlink from the
# cache, precompile bytecode now because /app is read-only at runtime.
ENV UV_PYTHON_DOWNLOADS=never \
    UV_PYTHON=/usr/bin/python \
    UV_LINK_MODE=copy \
    UV_COMPILE_BYTECODE=1 \
    UV_PROJECT_ENVIRONMENT=/app/venv

WORKDIR /src
# Dependencies first, so source edits do not invalidate this layer.
COPY pyproject.toml uv.lock README.md ./
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --locked --no-dev --no-install-project

COPY src ./src
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --locked --no-dev --no-editable \
 && /app/venv/bin/certferry --version

# ---------------------------------------------------------------------------------------------
# 2. Assemble the distroless root: a copy of the minimal python image plus the OpenSSH client,
#    a busybox /bin/sh (for string commands), kubectl and the venv. Everything is smoke
#    tested with chroot before it is copied into the final image.
# ---------------------------------------------------------------------------------------------
FROM ${PYTHON_DEV_IMAGE} AS assemble
USER root
COPY --from=base / /rootfs

RUN set -eux; \
    want="$(python -c 'import sys; print("%d.%d" % sys.version_info[:2])')"; \
    test -d "/rootfs/usr/lib/python${want}" \
      || { echo "python and python-dev images differ (need python${want})" >&2; exit 1; }; \
    mkdir -p /rootfs/etc/apk; \
    cp -a /etc/apk/keys /etc/apk/repositories /rootfs/etc/apk/; \
    apk add --no-cache --no-scripts --root /rootfs openssh-client busybox; \
    if [ ! -e /rootfs/bin/sh ]; then \
      bb="$(cd /rootfs && ls usr/bin/busybox bin/busybox 2>/dev/null | head -n1)"; \
      ln -s "/${bb}" /rootfs/bin/sh; \
    fi; \
    ldconfig -r /rootfs || true; \
    rm -rf /rootfs/etc/apk/keys /rootfs/var/cache/apk/*; \
    install -d -m 0755 /rootfs/etc/certferry; \
    install -d -o 65532 -g 65532 -m 0700 /rootfs/home/nonroot/.ssh /rootfs/home/nonroot/.kube

COPY --from=kubectl /bin/kubectl /rootfs/usr/bin/kubectl
COPY --from=build /app/venv /rootfs/app/venv

RUN set -eux; \
    chroot /rootfs /bin/sh -c 'echo shell-ok'; \
    chroot /rootfs /usr/bin/ssh -V; \
    chroot /rootfs /usr/bin/scp 2>&1 | grep -qi usage; \
    chroot /rootfs /usr/bin/kubectl version --client; \
    for args in "--version" "--list-formats"; do \
      chroot /rootfs /usr/bin/python -c "import os, sys; os.setgid(65532); os.setuid(65532); \
os.execv('/app/venv/bin/certferry', ['certferry', sys.argv[1]])" "$args" >/dev/null; \
    done; \
    chroot /rootfs /usr/bin/python -c "import os; os.setgid(65532); os.setuid(65532); \
assert not os.access('/app/venv', os.W_OK), 'venv must not be writable by nonroot'"

# ---------------------------------------------------------------------------------------------
# 3. Default target: distroless runtime (no apk, no pip, no uv).
# ---------------------------------------------------------------------------------------------
FROM ${PYTHON_IMAGE} AS runtime
COPY --from=assemble /rootfs /

ENV PATH=/app/venv/bin:/usr/local/bin:/usr/bin:/bin \
    HOME=/home/nonroot \
    TMPDIR=/tmp \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    CERTFERRY_KUBECTL_CACHE_DIR=/tmp/kube-cache

USER 65532:65532
WORKDIR /home/nonroot
LABEL org.opencontainers.image.title="certferry" \
      org.opencontainers.image.description="Ship cert-manager TLS secrets to files, hosts and services" \
      org.opencontainers.image.source="https://github.com/asksven/certferry"

# The python base image's entrypoint is /usr/bin/python; replace it.
ENTRYPOINT ["/app/venv/bin/certferry"]
CMD ["--help"]

# ---------------------------------------------------------------------------------------------
# Alternative target: run on the python-dev mirror directly. Simpler and easier to debug (it
# has a shell and apk), but carries more packages; -dev is meant for builds only.
# ---------------------------------------------------------------------------------------------
FROM ${PYTHON_DEV_IMAGE} AS runtime-dev
USER root
RUN apk add --no-cache openssh-client \
 && install -d -m 0755 /etc/certferry \
 && install -d -o 65532 -g 65532 -m 0700 /home/nonroot/.ssh /home/nonroot/.kube
COPY --from=kubectl /bin/kubectl /usr/bin/kubectl
COPY --from=build /app/venv /app/venv

ENV PATH=/app/venv/bin:/usr/local/bin:/usr/bin:/bin \
    HOME=/home/nonroot \
    TMPDIR=/tmp \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    CERTFERRY_KUBECTL_CACHE_DIR=/tmp/kube-cache

USER 65532:65532
WORKDIR /home/nonroot
ENTRYPOINT ["/app/venv/bin/certferry"]
CMD ["--help"]

# Keep the hardened image as the default when no --target is given.
FROM runtime
