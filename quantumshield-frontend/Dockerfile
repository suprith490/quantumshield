# =====================================================================
# QuantumShield frontend — multi-stage Docker build
# =====================================================================
#
# A React app is not a running program in production. `npm run build`
# turns it into a folder of static files (HTML, one JS bundle, one CSS
# bundle). Nothing needs Node to serve those — a web server does it far
# better. So Node appears only in the build stage and is thrown away.
#
# The runtime stage is NGINX, which additionally acts as the reverse proxy
# that forwards /api and /ws to the backend container. That is what
# replaces Vite's dev proxy (vite.config.ts) once you leave development,
# and it is why the frontend can keep calling a relative '/api' baseURL in
# both environments without a single code change.

# ---------------------------------------------------------------------
# Stage 1: build the static bundle
# ---------------------------------------------------------------------
FROM node:22-alpine AS builder

WORKDIR /build

# Same dependency-caching trick as the backend Dockerfile: lockfile first,
# install, then source. Editing a .tsx file then reuses the cached
# node_modules layer instead of reinstalling every package.
COPY package.json package-lock.json ./

# `npm ci` rather than `npm install`:
#   - installs EXACTLY the versions pinned in package-lock.json, so the
#     image is reproducible; npm install may silently upgrade within
#     semver ranges and produce a different bundle tomorrow
#   - fails loudly if package.json and the lockfile disagree
#   - skips dependency resolution entirely, so it is faster
RUN npm ci

COPY . .
RUN npm run build

# ---------------------------------------------------------------------
# Stage 2: serve
# ---------------------------------------------------------------------
FROM nginx:1.27-alpine

# Site config goes in as a TEMPLATE, not a finished file. The official NGINX
# image runs envsubst over everything in /etc/nginx/templates at container
# start and writes the result to /etc/nginx/conf.d. That is what lets the
# same image work in Compose (BACKEND_ADDR=backend:9797, PORT=80) and on
# Render (BACKEND_ADDR=<service>:10000, PORT=10000), where no 'backend' DNS
# name exists and the platform picks the public port.
COPY nginx.conf.template /etc/nginx/templates/default.conf.template

# Compose keeps the original behaviour with no extra configuration.
ENV BACKEND_ADDR=backend:9797 \
    PORT=80

# Only the built output crosses over — no node_modules, no source, no
# lockfile. Typically ~25 MB total versus ~500 MB for the builder stage.
COPY --from=builder /build/dist /usr/share/nginx/html

EXPOSE 80

# daemon off keeps NGINX in the foreground. A container lives exactly as
# long as its main process, so a self-daemonising NGINX would fork to the
# background, the main process would exit, and Docker would conclude the
# container had finished and stop it immediately.
CMD ["nginx", "-g", "daemon off;"]
