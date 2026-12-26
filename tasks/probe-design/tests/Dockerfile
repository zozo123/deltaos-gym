FROM python:3.12-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76

WORKDIR /workspace
COPY --chmod=0600 deltaos_harness.py grade.py runner.py test.sh test_probe_design.py /tests/
RUN mkdir -p /logs/verifier \
    && chmod 0700 /tests/test.sh \
    && chmod -R go-rwx /tests /logs
