FROM ubuntu:24.04@sha256:541f4bc68ba6724c7bbf055e3f8e9fd1be134f690a5521a22e7904249ed82f09
# Bootstrap HTTPS for the dated Ubuntu archive before ca-certificates is installed.
COPY --from=python:3.12-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76 /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
ENV TZ=UTC
RUN sed -i 's|^URIs: .*|URIs: https://snapshot.ubuntu.com/ubuntu/20261224T000000Z/|' /etc/apt/sources.list.d/ubuntu.sources \
    && apt-get update --error-on=any \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        ca-certificates gcc libc6-dev binutils make clang llvm python3 cbmc \
        libbpf-dev linux-libc-dev \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/*

RUN useradd --uid 1001 --user-group --create-home --shell /bin/bash agent \
    && install -d -o agent -g agent -m 0755 /workspace
WORKDIR /workspace
COPY --chown=agent:agent --chmod=0644 rpl_predicate.c /workspace/
USER agent
