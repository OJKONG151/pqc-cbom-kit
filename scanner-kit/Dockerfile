# syntax=docker/dockerfile:1.7
# Transparent, zero-egress client-built PQC & CBOM scanner container.
#
# Supply-chain policy (post-Trivy hardening):
#   1. Clients build this Dockerfile locally from source — never pull opaque prebuilt images.
#   2. Pin BASE_IMAGE, CDXGEN_VERSION, CBOMKIT_THEIA_COMMIT, and SEMGREP_VERSION
#      to exact digests/commit SHAs using ./pin-upstreams.sh before handing off.
#   3. Run with `--network=none` and mount target repositories read-only (`:ro`).

ARG BASE_IMAGE=python:3.12-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64
FROM ${BASE_IMAGE}

LABEL org.opencontainers.image.title="pqc-cbom-scanner-kit" \
      org.opencontainers.image.description="Auditable, zero-egress PQC and CycloneDX CBOM discovery kit"

ARG DEBIAN_FRONTEND=noninteractive
ARG NODE_MAJOR=22
ARG CDXGEN_VERSION=12.9.3
ARG SEMGREP_VERSION=1.102.0
ARG CBOMKIT_THEIA_REPO=https://github.com/PQCA/cbomkit-theia.git
ARG CBOMKIT_THEIA_COMMIT=943689f6f8a9dd1b19e5e43abdb306be1191777f
ARG INSTALL_CBOMKIT_THEIA=false

RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates \
      curl \
      git \
      jq \
      openssl \
    && rm -rf /var/lib/apt/lists/*

# Install Semgrep + setuptools<81 (preserves pkg_resources for opentelemetry in semgrep 1.102)
RUN pip install --no-cache-dir "setuptools<81" "semgrep==${SEMGREP_VERSION}"

# Install Node.js & OWASP cdxgen for CycloneDX 1.6/1.7 dependency & reachability BOMs
RUN curl -fsSL "https://deb.nodesource.com/setup_${NODE_MAJOR}.x" | bash - \
    && apt-get install -y --no-install-recommends nodejs \
    && npm install -g "@cyclonedx/cdxgen@${CDXGEN_VERSION}" \
    && apt-get purge -y curl \
    && rm -rf /var/lib/apt/lists/* /root/.npm

# Optional: build cbomkit-theia from an exact commit SHA when Go toolchain is enabled
RUN if [ "${INSTALL_CBOMKIT_THEIA}" = "true" ]; then \
      apt-get update && apt-get install -y --no-install-recommends golang-go \
      && git clone --no-checkout "${CBOMKIT_THEIA_REPO}" /tmp/cbomkit-theia \
      && git -C /tmp/cbomkit-theia checkout "${CBOMKIT_THEIA_COMMIT}" \
      && cd /tmp/cbomkit-theia && go build -o /usr/local/bin/cbomkit-theia . \
      && rm -rf /tmp/cbomkit-theia /root/go \
      && apt-get purge -y golang-go && apt-get autoremove -y \
      && rm -rf /var/lib/apt/lists/*; \
    fi

# Copy local kit components (rules + normalizer/sanitizer Python package)
WORKDIR /opt/pqc-cbom-kit
COPY pyproject.toml README.md /opt/pqc-cbom-kit/
COPY src /opt/pqc-cbom-kit/src
COPY rules /opt/pqc-cbom-kit/rules
COPY scanner-kit/run-local-scan.sh /usr/local/bin/run-local-scan.sh

RUN chmod +x /usr/local/bin/run-local-scan.sh \
    && pip install --no-cache-dir --no-deps --no-build-isolation -e /opt/pqc-cbom-kit \
    && SEMGREP_ENABLE_VERSION_CHECK=0 semgrep --version \
    && SEMGREP_ENABLE_VERSION_CHECK=0 semgrep scan --validate --config /opt/pqc-cbom-kit/rules/semgrep \
    && cdxgen --version

ENV PYTHONPATH=/opt/pqc-cbom-kit/src

# Run as non-root user
RUN useradd --create-home --uid 10001 scanner
USER scanner

WORKDIR /work
ENTRYPOINT ["/usr/local/bin/run-local-scan.sh"]
