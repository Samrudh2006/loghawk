# LogHawk in a container: the CLI over a directory of logs.
#
#   docker build -t loghawk .
#   docker run --rm -v "$PWD/logs:/data:ro" loghawk triage --input auth.log
#   docker run --rm -v "$PWD/logs:/data:ro" -v "$PWD/out:/out" \
#     loghawk triage --input auth.log --out /out
#   docker run --rm -v "$PWD/logs:/data:ro" loghawk explain --input auth.log
#
# Writing the run into a mounted directory needs that directory writable by the
# container's user, which is uid 10001 and not yours: either run with
# `--user "$(id -u):$(id -g)"`, or `chown 10001 out/` on the host. BeaconHunter's
# first container run in CI failed on exactly this, with "Permission denied".
#
# The engine has no dependency outside the standard library, so this is a Python
# base plus this source tree: no compiler, no wheel to build, nothing to download
# at run time. The rules ship inside the package, so an image with no mount at all
# can still run `loghawk demo`.
FROM python:3.12-slim

LABEL org.opencontainers.image.title="LogHawk" \
      org.opencontainers.image.description="SOC log triage: ATT&CK-mapped detections, scored alerts and incident tickets" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.source="https://github.com/Samrudh2006/loghawk"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
# rules/ is copied because setup.py puts it inside the package at build time; without
# it the image builds fine and then refuses to run, which is what the first container
# run in CI found: "no rules loaded from .../site-packages/rules".
COPY rules ./rules
COPY setup.py ./
COPY loghawk ./loghawk
RUN python -m pip install --no-cache-dir --no-input . \
 && useradd --uid 10001 --create-home --shell /usr/sbin/nologin analyst \
 && mkdir -p /data /out \
 && chown 10001 /data /out

# The logs are mounted read-only at /data and the working directory is there, so a
# file is named by its path inside the mount rather than by a path on the host.
WORKDIR /data
USER 10001
ENTRYPOINT ["loghawk"]
CMD ["demo"]
