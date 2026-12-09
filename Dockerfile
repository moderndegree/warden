# warden serve in a container. Non-root, no shell needed at runtime, read-only root filesystem friendly.
# A container's listener is 0.0.0.0, which warden treats as public: it refuses to start without TLS and auth.
# Mount a keys file (`warden keys --keys keys.json new NAME`) and a certificate; see deploy/compose.yaml.
FROM python:3.13-slim AS build
WORKDIR /src
COPY pyproject.toml README.md LICENSE NOTICE ./
COPY warden ./warden
RUN pip wheel --no-deps --wheel-dir /dist . && pip wheel --wheel-dir /dist PyYAML

FROM python:3.13-slim
RUN groupadd --system --gid 10001 warden && useradd --system --uid 10001 --gid 10001 --home-dir /var/lib/warden --create-home warden
COPY --from=build /dist /dist
RUN pip install --no-cache-dir --no-index --find-links /dist warden-guardrails && rm -rf /dist
ENV WARDEN_CONFIG_DIR=/etc/warden \
    WARDEN_STATE_DIR=/var/lib/warden \
    WARDEN_EVENTS_PATH=/var/lib/warden/events.jsonl \
    PYTHONDONTWRITEBYTECODE=1
USER 10001
EXPOSE 8750
VOLUME ["/var/lib/warden"]
HEALTHCHECK --interval=30s --timeout=3s CMD ["python", "-c", "import ssl,urllib.request as u; c=ssl.create_default_context(); c.check_hostname=False; c.verify_mode=ssl.CERT_NONE; u.urlopen('https://127.0.0.1:8750/healthz', context=c, timeout=2)"]
ENTRYPOINT ["warden", "serve", "--host", "0.0.0.0", "--port", "8750"]
CMD ["--keys", "/run/secrets/warden-keys.json", "--tls-cert", "/run/secrets/tls.crt", "--tls-key", "/run/secrets/tls.key"]
