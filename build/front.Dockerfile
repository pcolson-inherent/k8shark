# k8shark front image — builds the React dashboard and serves it via nginx,
# which reverse-proxies /api and /ws to the hub service.
FROM node:22-alpine@sha256:4e5e4d771c83a7427bf92fa7706b43a3bb0e0374ff2583319a4af2e46e05e694 AS build
WORKDIR /ui
COPY ui/package.json ui/package-lock.json* ./
# The npm cache mount needs BuildKit (default builder since Docker 23, always
# used by `docker buildx`). It's a local-dev speedup only: CI's layer cache
# export doesn't carry cache mounts, so a cold CI build behaves exactly as
# before.
RUN --mount=type=cache,target=/root/.npm \
    npm ci --no-audit --no-fund
COPY ui/ .
RUN npm run build

FROM nginx:1.31.0-alpine@sha256:2f07d83bf561b506400dc183b1b2003803e39efbd22451f848adaba14d28c7c7
# The official nginx image envsubst's /etc/nginx/templates/*.template at startup
# using env vars set by the chart. Tokens default to empty so the entrypoint
# substitutes them even in unauthenticated deployments.
COPY --chmod=755 build/front-hosts.sh /docker-entrypoint.d/19-front-hosts.sh
COPY build/nginx.conf.template /etc/nginx/templates/default.conf.template
COPY --from=build /ui/dist /usr/share/nginx/html
# The chart runs this container as the non-root `nginx` user (uid 101) with
# all capabilities dropped, so it can't chown these at startup like the
# stock image does when started as root — pre-own them at build time instead.
RUN chown -R nginx:nginx /var/cache/nginx /etc/nginx/conf.d /run
ENV HUB_HOST=k8shark-hub HUB_PORT=8898 HUB_SCHEME=http HUB_TOKEN="" HUB_CAPTURE_TOKEN=""
ENV HUB_TLS_SERVER_NAME='$proxy_host' HUB_TLS_CA_FILE=/etc/ssl/certs/ca-certificates.crt
EXPOSE 80
