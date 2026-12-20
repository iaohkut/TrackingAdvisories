# Image for Vuln Tracker jobs. Build with:  python -m vuln_tracker build-image
#
# Only the tools the read/report skills need. Claude Code itself is NOT installed here: the host's
# native `claude` binary is mounted read-only at run time, so jobs use the same version as the host.
# No gh, no msmtp, no ssh client, no docker CLI.
FROM debian:trixie-slim

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      ca-certificates python3 git curl jq ripgrep procps file \
 && rm -rf /var/lib/apt/lists/*

ENV HOME=/home/runner \
    DISABLE_AUTOUPDATER=1
WORKDIR /home/runner
LABEL org.opencontainers.image.title="vuln-tracker-job" \
      org.opencontainers.image.description="Isolated runner for vuln-* Claude Code skills"
