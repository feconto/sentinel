# SENTINEL API (NestJS). Contexto de build: raiz del repo.
# Nuclei se copia del binario oficial: nunca se monta el socket de Docker en este
# contenedor, Nuclei corre como proceso hijo del propio API, sin privilegios extra.
FROM projectdiscovery/nuclei:latest AS nuclei

FROM node:22-bookworm-slim
WORKDIR /app
RUN apt-get update && apt-get install -y --no-install-recommends openssl ca-certificates \
  && rm -rf /var/lib/apt/lists/*
COPY --from=nuclei /usr/local/bin/nuclei /usr/local/bin/nuclei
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
