# Imagem base multiarquitetura do Home Assistant (o Docker escolhe a da máquina).
FROM ghcr.io/home-assistant/base-python:3.12-alpine3.22

LABEL \
    org.opencontainers.image.title="HA Security Auditor" \
    org.opencontainers.image.description="Auditor de segurança para Home Assistant" \
    org.opencontainers.image.source="https://github.com/diogocaseca/ha-security-auditor" \
    org.opencontainers.image.licenses="MIT"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

# Correções de segurança dos pacotes do Alpine (OpenSSL, expat, libxml2…) que saíram depois da imagem base:
# a base do HA é publicada de tempos em tempos, e o auditor fala HTTPS com GitHub e registros o tempo todo.
RUN apk upgrade --no-cache

# Trivy (scanner de imagens) em versão fixa, com SHA-256 conferido.
ARG BUILD_ARCH=amd64
ARG TRIVY_VERSION=0.76.2
RUN set -eu; \
    case "${BUILD_ARCH}" in \
      amd64)   T=Linux-64bit; S=bc0fc726e017b8927a62b2d3531d7a84ee01769daf5c99ed866dced54089fdbf ;; \
      aarch64) T=Linux-ARM64; S=ab9d51f86e6a5fb936f605faff6b593ac51bc378fff4d3e8b9d58358b9c367c3 ;; \
      *) echo "Arquitetura não suportada: ${BUILD_ARCH}" >&2; exit 1 ;; \
    esac; \
    curl -fsSL -o /tmp/trivy.tgz \
      "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_${T}.tar.gz"; \
    echo "${S}  /tmp/trivy.tgz" | sha256sum -c -; \
    tar -xzf /tmp/trivy.tgz -C /usr/local/bin trivy; \
    rm /tmp/trivy.tgz; \
    trivy --version

# Dependências Python fixadas por versão e hash; só wheels prontas
# (nada de compilar código-fonte de terceiros durante o build).
COPY app/requirements.txt /app/requirements.txt
RUN pip install --require-hashes --only-binary=:all: -r /app/requirements.txt

COPY app/auditor /app/auditor
COPY app/rules /app/rules
COPY rootfs/ /

RUN chmod 0755 /run.sh

WORKDIR /app

# Sem s6-overlay: o processo principal é o run.sh, sob o tini do Docker
# (init: true no config.yaml). Isso mantém o perfil AppArmor enxuto.
ENTRYPOINT []
CMD ["/run.sh"]
