# Application image: Python CLI/TUI, web UI, Semgrep, native-hunt, Gitleaks and Trivy.
# The separate ci/scanners.Dockerfile only isolates full-profile target builds.
FROM node:24.24.0-slim@sha256:57701ab7c5e907b8a28c043c4ae5dad66156fc2016bc05602f07d688cf2c0202 AS web
WORKDIR /web
COPY web-ui/package.json web-ui/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY web-ui ./
RUN npm run build

FROM python:3.12-slim-bookworm@sha256:632b142d1919e68b62ff253ce73cec78dc0ea7ae7809f096f50e36311ac3d0b2
RUN apt-get update && apt-get install -y --no-install-recommends git && rm -rf /var/lib/apt/lists/*
WORKDIR /opt/source
COPY requirements-scanners.lock ./
RUN pip install --no-cache-dir --require-hashes -r requirements-scanners.lock
COPY ci/launch.py ci/launch.py
RUN python ci/launch.py scanners /usr/local/bin
COPY pyproject.toml README.md ./
COPY src src
COPY --from=web /web/dist src/vulnscan/web/static/app
RUN pip install --no-cache-dir --no-build-isolation --no-deps .

# The database, reports, provider profiles and saved keys are all relative to /data.
RUN useradd --uid 1000 --create-home agent && install -d -o agent -g agent /data
USER agent
WORKDIR /data
VOLUME /data
ENV DEVSECOPS_NATIVE=python PYTHONUNBUFFERED=1
# Links the GHCR package to its repository.
LABEL org.opencontainers.image.source=https://github.com/ppk205/DevSecOps-Agent \
      org.opencontainers.image.licenses=MIT
ENTRYPOINT ["devsecops-agent"]
# The dashboard only binds to localhost (SRS QR-11); run it with --network host.
CMD ["serve", "--host", "127.0.0.1", "--port", "8000"]
