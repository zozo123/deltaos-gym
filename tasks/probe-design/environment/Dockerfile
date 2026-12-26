FROM python:3.12-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76

RUN useradd --uid 1001 --user-group --create-home --shell /bin/bash agent \
    && install -d -o agent -g agent -m 0755 /workspace
WORKDIR /workspace
COPY --chown=agent:agent --chmod=0644 solver.py /workspace/
USER agent
