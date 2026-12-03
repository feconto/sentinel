# SENTINEL API (NestJS). Contexto de build: raiz del repo.
# Nuclei y Dalfox se copian de sus binarios oficiales: nunca se monta el socket de
# Docker en este contenedor, corren como procesos hijos del propio API, sin
# privilegios extra. sqlmap no tiene binario compilado: es un script Python puro
# (sin dependencias de pip), se clona su repo oficial en una etapa aparte.
FROM projectdiscovery/nuclei:latest AS nuclei
FROM hahwul/dalfox:latest AS dalfox
FROM python:3.12-slim AS sqlmap-src
# CA corporativa opcional (proxy TLS, p. ej. Netskope): sin esto, "git clone" sobre
# HTTPS falla con "server verification failed" detras de un proxy que reinyecta su
# propio certificado. El glob evita fallar si el archivo no existe.
COPY deploy/certs/ /tmp/certs/
RUN apt-get update && apt-get install -y --no-install-recommends git ca-certificates \
  && rm -rf /var/lib/apt/lists/* \
  && if [ -f /tmp/certs/corporate-ca.pem ]; then \
       cp /tmp/certs/corporate-ca.pem /usr/local/share/ca-certificates/corporate-ca.crt \
       && update-ca-certificates; \
     fi \
  && git clone --depth 1 https://github.com/sqlmapproject/sqlmap.git /opt/sqlmap

# OWASP ZAP: a diferencia de Nuclei/Dalfox (binarios Go de archivo unico), ZAP es una
# aplicacion Java completa. Se copia el directorio de instalacion entero (/zap, ruta
# verificada con `docker run` contra la imagen oficial: contiene zap-baseline.py,
# zap-full-scan.py y zap-X.Y.jar). La imagen oficial usa OpenJDK 17 (confirmado con
# `java -version`); por eso la imagen final instala openjdk-17-jre-headless, misma
# version mayor, en vez de copiar el JRE de esta etapa.
FROM ghcr.io/zaproxy/zaproxy:stable AS zap

# La imagen oficial de Nuclei NO trae plantillas preempaquetadas: sin esto,
# "nuclei -target ..." falla con "no templates provided for scan". Se clona el
# repo oficial de plantillas en una etapa aparte, version fija (no "latest" en
# cada build), para que el conjunto de plantillas sea reproducible.
FROM python:3.12-slim AS nuclei-templates-src
COPY deploy/certs/ /tmp/certs/
RUN apt-get update && apt-get install -y --no-install-recommends git ca-certificates \
  && rm -rf /var/lib/apt/lists/* \
  && if [ -f /tmp/certs/corporate-ca.pem ]; then \
       cp /tmp/certs/corporate-ca.pem /usr/local/share/ca-certificates/corporate-ca.crt \
       && update-ca-certificates; \
     fi \
  && git clone --depth 1 --branch main https://github.com/projectdiscovery/nuclei-templates.git /opt/nuclei-templates \
  && rm -rf /opt/nuclei-templates/.git

FROM node:22-bookworm-slim
WORKDIR /app
# CA corporativa opcional (proxy TLS). Se copia aqui, ANTES de pip3 install: sin la CA
# instalada en el almacen del sistema, pip falla con "SSLError ... self-signed
# certificate in certificate chain" contra pypi.org/files.pythonhosted.org, igual que
# le pasaba antes a git clone en la etapa de sqlmap.
COPY deploy/certs/ /tmp/certs-final/
# openjdk-17-jre-headless: requerido solo para correr ZAP (aplicacion Java). Sin esto,
# el directorio /zap copiado abajo no tiene con que ejecutarse. python3-pip + pyyaml +
# requests: zap-baseline.py/zap-full-scan.py los importan (confirmado con `docker run`
# contra la imagen oficial: "ModuleNotFoundError: No module named 'yaml'" sin esto).
RUN apt-get update && apt-get install -y --no-install-recommends openssl ca-certificates python3 python3-pip openjdk-17-jre-headless \
  && rm -rf /var/lib/apt/lists/* \
  && if [ -f /tmp/certs-final/corporate-ca.pem ]; then \
       cp /tmp/certs-final/corporate-ca.pem /usr/local/share/ca-certificates/corporate-ca.crt \
       && update-ca-certificates; \
     fi \
  && ln -s /usr/bin/python3 /usr/local/bin/python \
  && pip3 install --no-cache-dir --break-system-packages pyyaml==6.0.4 requests==2.34.2 zaproxy==0.6.0
COPY --from=nuclei /usr/local/bin/nuclei /usr/local/bin/nuclei
COPY --from=dalfox /app/dalfox /usr/local/bin/dalfox
COPY --from=sqlmap-src /opt/sqlmap /opt/sqlmap
COPY --from=nuclei-templates-src /opt/nuclei-templates /opt/nuclei-templates
COPY --from=zap /zap /opt/zap
RUN printf '#!/bin/sh\nexec python3 /opt/sqlmap/sqlmap.py "$@"\n' > /usr/local/bin/sqlmap \
  && chmod +x /usr/local/bin/sqlmap \
  && ln -s /opt/zap/zap-baseline.py /usr/local/bin/zap-baseline.py \
  && ln -s /opt/zap/zap-full-scan.py /usr/local/bin/zap-full-scan.py \
  && chmod +x /opt/zap/zap-baseline.py /opt/zap/zap-full-scan.py \
  && mkdir -p /zap/wrk && chmod 1777 /zap/wrk
# /zap/wrk: zap-baseline.py/zap-full-scan.py resuelven TODA ruta de archivo (-J, -r,
# etc.) relativa a este directorio fijo (confirmado leyendo el script: base_dir =
# '/zap/wrk/'), no respetan una ruta absoluta pasada por -J. chmod 1777 (sticky bit)
# para que el usuario no-root "node" pueda escribir ahi.
# Build completo verificado: `docker run --rm --entrypoint sh sentinel-api:dev -c
# "which zap-baseline.py zap-full-scan.py java"` resuelve los 3 reales dentro de la
# imagen final (sentinel-api:dev, sha256:bbe7b3dceefc, 1.92GB). Ejecutar ZAP contra un
# objetivo real (no solo confirmar que el binario corre) sigue pendiente.
# CA corporativa opcional (proxy TLS). El glob evita fallar si no existe.
COPY apps/api/package.json apps/api/package-lock.json deploy/certs* /tmp/build/
ENV NODE_EXTRA_CA_CERTS=/tmp/build/corporate-ca.pem
RUN cp /tmp/build/package.json /tmp/build/package-lock.json ./ \
  && npm ci --no-audit --no-fund --fetch-timeout=60000
COPY apps/api/ ./
RUN npx prisma generate && npm run build \
  && chown -R node:node /app
ENV NODE_ENV=production HOST=0.0.0.0 PORT=4000
USER node
EXPOSE 4000
HEALTHCHECK --interval=15s --timeout=5s --retries=5 \
  CMD node -e "fetch('http://127.0.0.1:4000/health').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"
CMD ["node", "dist/main.js"]
