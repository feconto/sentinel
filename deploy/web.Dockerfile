# SENTINEL Web (Next.js standalone). Contexto de build: raiz del repo.
FROM node:22-bookworm-slim AS build
WORKDIR /app
COPY apps/web/package.json apps/web/package-lock.json deploy/certs* /tmp/build/
ENV NODE_EXTRA_CA_CERTS=/tmp/build/corporate-ca.pem NEXT_TELEMETRY_DISABLED=1
RUN cp /tmp/build/package.json /tmp/build/package-lock.json ./ \
  && npm ci --no-audit --no-fund --fetch-timeout=60000
COPY apps/web/ ./
ARG NEXT_PUBLIC_API_URL=http://127.0.0.1:4000
ENV NEXT_PUBLIC_API_URL=$NEXT_PUBLIC_API_URL
RUN npm run build

FROM node:22-bookworm-slim
WORKDIR /app
ENV NODE_ENV=production NEXT_TELEMETRY_DISABLED=1 HOSTNAME=0.0.0.0 PORT=3000
COPY --from=build --chown=node:node /app/.next/standalone ./
COPY --from=build --chown=node:node /app/.next/static ./.next/static
USER node
EXPOSE 3000
HEALTHCHECK --interval=15s --timeout=5s --retries=5 \
  CMD node -e "fetch('http://127.0.0.1:3000/').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"
CMD ["node", "server.js"]
