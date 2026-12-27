FROM python:3.13-slim-bookworm@sha256:e7eb637a371cde6969075753238611dfda78dc9eeea4b5790708ebf4f1addee7
ARG GITLEAKS=8.30.1 GITLEAKS_SHA=551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb
ARG OSV=2.8.1 OSV_SHA=57f5f728d1d2e5fe74c38e9e900d3ce707316b206360cfc3a798eb997d183b1f
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl git \
    && curl -fsSL -o /tmp/gitleaks.tgz "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS}/gitleaks_${GITLEAKS}_linux_x64.tar.gz" \
    && curl -fsSL -o /usr/local/bin/osv-scanner "https://github.com/google/osv-scanner/releases/download/v${OSV}/osv-scanner_linux_amd64" \
    && echo "${GITLEAKS_SHA}  /tmp/gitleaks.tgz" | sha256sum -c - && echo "${OSV_SHA}  /usr/local/bin/osv-scanner" | sha256sum -c - \
    && tar -xzf /tmp/gitleaks.tgz -C /usr/local/bin gitleaks && chmod 0755 /usr/local/bin/gitleaks /usr/local/bin/osv-scanner \
    && rm -rf /tmp/gitleaks.tgz /var/lib/apt/lists/* && apt-get purge -y curl && apt-get autoremove -y \
    && useradd --uid 10001 --create-home --shell /usr/sbin/nologin scanner
COPY scan.py serve.py gitleaks.toml osv-scanner.toml /app/
USER scanner
WORKDIR /app
# Every outgoing request passes through the Worker, which presents Cloudflare's own certificate.
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 \
    GIT_SSL_CAINFO=/etc/cloudflare/certs/cloudflare-containers-ca.crt \
    SSL_CERT_FILE=/etc/cloudflare/certs/cloudflare-containers-ca.crt
EXPOSE 8080
CMD ["python", "serve.py"]
