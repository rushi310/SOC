# syntax=docker/dockerfile:1.7
# CyberSOC web image: production Angular build served by unprivileged Nginx, which also proxies /api to the API.
#   docker build -t cybersoc-web:local cybersoc/cybersoc-angular
# API_UPSTREAM (default api:8080) is substituted into the Nginx config at container start.

# ---- build ---------------------------------------------------------------------------------------------------------
FROM node:22.11.0-alpine AS build
WORKDIR /src
COPY package.json package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY . .
RUN npx ng build --configuration production

# ---- runtime -------------------------------------------------------------------------------------------------------
FROM nginxinc/nginx-unprivileged:1.27.3-alpine
LABEL org.opencontainers.image.title="cybersoc-web" \
      org.opencontainers.image.description="CyberSOC Enterprise web UI (Angular + Nginx)" \
      org.opencontainers.image.licenses="UNLICENSED"
ENV API_UPSTREAM=api:8080
COPY nginx/default.conf.template /etc/nginx/templates/default.conf.template
COPY nginx/security-headers.conf nginx/proxy-api.conf /etc/nginx/snippets/
COPY --from=build /src/dist/cybersoc-angular/ /usr/share/nginx/html/
# nginx-unprivileged runs as uid 101 and listens on 8080.
EXPOSE 8080
HEALTHCHECK --interval=15s --timeout=3s --start-period=10s --retries=3 \
  CMD wget -q -O /dev/null http://127.0.0.1:8080/healthz || exit 1
