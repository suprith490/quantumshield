# =====================================================================
# QuantumShield — single-image build (frontend + backend in one container)
# =====================================================================
#
# WHY THIS EXISTS
# ---------------
# Render's free web services can SEND private-network traffic but cannot
# RECEIVE it. A frontend service proxying to a separate backend service over
# the private network therefore gets 502s on every /api call. This image
# sidesteps that by making the whole stack ONE web service:
#
#   browser ──▶ :$PORT  NGINX ─┬─▶ static React bundle   (built in stage 1)
#                              └─▶ 127.0.0.1:9797 Spring Boot (stage 2)
#
# That keeps the exact same topology the Compose stack had -- one origin,
# no CORS, /api prefix stripped by NGINX, /ws upgraded for WebSockets -- but
# over loopback instead of a private network. Render now sees a single
# service, so there is one spin-down, one health check, and no networking
# limitation to work around.
#
# The per-app Dockerfiles under quantumshield/ and quantumshield-frontend/
# are intentionally left untouched: `docker compose up` and CI still use
# them. This file is the Render-specific packaging.

# ---------------------------------------------------------------------
# Stage 1: build the React bundle
# ---------------------------------------------------------------------
FROM node:22-alpine AS frontend

WORKDIR /build

# Lockfile first, then install, then source: editing a .tsx file reuses the
# cached node_modules layer instead of re-downloading every package.
COPY quantumshield-frontend/package.json quantumshield-frontend/package-lock.json ./
RUN npm ci

COPY quantumshield-frontend/ ./
RUN npm run build

# ---------------------------------------------------------------------
# Stage 2: build the Spring Boot fat jar
# ---------------------------------------------------------------------
FROM maven:3.9-eclipse-temurin-21 AS backend

WORKDIR /build

# Same ordering trick as the standalone backend image: dependencies change
# rarely, source changes constantly.
COPY quantumshield/pom.xml .
RUN mvn -B dependency:go-offline

COPY quantumshield/src ./src

# Tests run in CI (.github/workflows/ci.yml), not during the image build.
RUN mvn -B clean package -DskipTests

# ---------------------------------------------------------------------
# Stage 3: JRE only (no compiler) to graft into the runtime image
# ---------------------------------------------------------------------
# Both this stage and the runtime stage are Alpine/musl, so the JRE binaries
# copied across are guaranteed to run. This is more deterministic than
# relying on a particular openjdk package existing in Alpine's repo.
FROM eclipse-temurin:21-jre-alpine AS jre

# ---------------------------------------------------------------------
# Stage 4: runtime — NGINX + JRE
# ---------------------------------------------------------------------
FROM nginx:1.27-alpine

# JRE from stage 3.
COPY --from=jre /opt/java/openjdk /opt/java/openjdk
ENV JAVA_HOME=/opt/java/openjdk \
    PATH="/opt/java/openjdk/bin:$PATH"

# su-exec drops privileges for the Java process, mirroring the standalone
# backend image which deliberately does not run the app as root.
RUN apk add --no-cache su-exec \
    && adduser -D -H -s /sbin/nologin qs \
    && mkdir -p /app

WORKDIR /app

# The fat jar and the static bundle.
COPY --from=backend /build/target/*.jar /app/app.jar
COPY --from=frontend /build/dist /usr/share/nginx/html

# Reuse the SAME nginx template the standalone frontend image uses. It lives
# in /etc/nginx/templates, so the official NGINX entrypoint runs envsubst
# over it at container start, substituting only the variables that are
# actually defined (BACKEND_ADDR, PORT) and leaving nginx's own $uri/$host
# untouched.
COPY quantumshield-frontend/nginx.conf.template /etc/nginx/templates/default.conf.template

# Starts Spring Boot on loopback and waits for health before NGINX takes
# over as PID 1's foreground process.
COPY deploy/start-backend.sh /docker-entrypoint.d/10-start-backend.sh
RUN chmod +x /docker-entrypoint.d/10-start-backend.sh \
    && chown -R qs:qs /app

# NGINX serves the public port ($PORT, Render sets 10000); the backend is
# bound to loopback and is unreachable from outside the container.
ENV PORT=10000 \
    BACKEND_ADDR=127.0.0.1:9797

EXPOSE 10000

# Container-aware JVM flags. The heap is tied to the container's memory
# limit (Render free = 512 MB) rather than the host's, so the JVM does not
# request more than the cgroup allows and get OOM-killed.
ENV JAVA_OPTS="-XX:MaxRAMPercentage=70 -Djava.security.egd=file:/dev/./urandom"

# The official NGINX entrypoint runs /docker-entrypoint.d/* then execs CMD.
CMD ["nginx", "-g", "daemon off;"]
