#!/bin/sh
# =====================================================================
# Launch the Spring Boot backend on loopback before NGINX starts.
# =====================================================================
#
# The official NGINX image runs every executable in /docker-entrypoint.d/
# in sorted order, then execs the container CMD (nginx). Starting the backend
# here means that by the time NGINX binds $PORT, there is already something
# behind the /api and /ws proxy, so Render's HTTP health check is not met by
# a wall of 502s while the JVM boots.
#
# The backend binds to 127.0.0.1 ONLY:
#   * $PORT (10000 on Render) belongs to NGINX and is the public entrypoint
#   * the backend must not be reachable except through the proxy, otherwise
#     clients could bypass it and the X-Forwarded-For the rate limiter and
#     audit log depend on would be meaningless
set -eu

BACKEND_PORT=9797

# Command-line arguments outrank both environment variables and
# application.properties in Spring's property order, so these two flags win
# regardless of the PORT env var (which is 10000 because NGINX needs it).
# application.properties still says server.port=${PORT:9797}; the flag
# overrides that resolved value.
BACKEND_ARGS="--server.port=${BACKEND_PORT} --server.address=127.0.0.1"

# Heap sizing is tied to the container limit (free plan = 512 MB). The
# standalone backend image sets the same flags in its own Dockerfile.
JAVA_OPTS="${JAVA_OPTS:--XX:MaxRAMPercentage=70 -Djava.security.egd=file:/dev/./urandom}"

echo "[start-backend] launching Spring Boot on 127.0.0.1:${BACKEND_PORT}"
# Backgrounded so this script can return and let the entrypoint start NGINX.
# su-exec drops to the unprivileged 'qs' user, mirroring the standalone
# backend image which deliberately does not run the app as root.
# shellcheck disable=SC2086
su-exec qs sh -c "exec java $JAVA_OPTS -jar /app/app.jar $BACKEND_ARGS" &

# Wait for the app to report UP before handing control back to the entrypoint.
# Bounded so a broken build still yields a container with logs, rather than
# hanging forever. Free instances get 0.1 CPU, so a cold JVM start can take
# a while; two minutes is generous but still under Render's 15-minute limit.
i=0
while [ "$i" -lt 60 ]; do
    if wget -q --spider "http://127.0.0.1:${BACKEND_PORT}/actuator/health" 2>/dev/null; then
        echo "[start-backend] backend is healthy"
        exit 0
    fi
    i=$((i + 1))
    sleep 2
done

echo "[start-backend] WARNING: backend not healthy after 120s; starting NGINX anyway"
exit 0
