# =====================================================================
# QuantumShield backend — multi-stage Docker build
# =====================================================================
#
# WHY TWO STAGES (this is the whole idea of a multi-stage build):
#
# Building the app needs a JDK, Maven, and every dependency jar — roughly
# 800 MB of tooling. RUNNING the app needs a JRE and one fat jar, about
# 200 MB. A single-stage build would ship all the build tooling to
# production, and that is not just wasteful:
#
#   • bigger images are slower to push, pull, and start
#   • every extra package is extra attack surface (a compiler and a build
#     tool inside a running container are useful things for an attacker
#     to find)
#   • your source code and Maven credentials would ride along in the
#     final image layers, where anyone with the image can read them
#
# The `builder` stage below is discarded entirely once the jar is
# extracted. Only what is explicitly COPY --from=builder survives.

# ---------------------------------------------------------------------
# Stage 1: build
# ---------------------------------------------------------------------
FROM maven:3.9-eclipse-temurin-21 AS builder

WORKDIR /build

# Copy ONLY the pom first, then resolve dependencies, THEN copy source.
# This ordering is deliberate and is the single biggest Docker build-speed
# win available here. Docker caches each layer and re-runs a layer only if
# its inputs changed. Dependencies change rarely; source changes constantly.
# Copying source first would invalidate the dependency layer on every edit
# and re-download the internet each build. This way, editing a .java file
# reuses the cached dependency layer and the build takes seconds.
COPY pom.xml .
RUN mvn -B dependency:go-offline

COPY src ./src

# -DskipTests here is intentional: tests belong in CI (see
# .github/workflows/ci.yml), which runs them on every push and refuses to
# build an image if they fail. Running them again during the image build
# would double the build time to re-prove something already proven.
RUN mvn -B clean package -DskipTests

# ---------------------------------------------------------------------
# Stage 2: runtime
# ---------------------------------------------------------------------
# JRE, not JDK: no compiler needed to run a jar.
FROM eclipse-temurin:21-jre

# Run as a NON-ROOT user. By default a container process runs as root, and
# if an attacker achieves code execution inside the container they inherit
# it — which makes escaping to the host meaningfully easier. This user owns
# nothing but the app directory and cannot install packages or write
# outside it. It is one line, and it is the highest-value hardening step
# available in a Dockerfile.
RUN groupadd --system quantumshield \
    && useradd --system --gid quantumshield --home /app quantumshield

WORKDIR /app

COPY --from=builder /build/target/*.jar app.jar
RUN chown -R quantumshield:quantumshield /app

USER quantumshield

EXPOSE 9797

# Container-aware JVM flags:
#   MaxRAMPercentage — the JVM's default heap sizing looks at the HOST's
#     memory, not the container's limit, so a JVM in a 512 MB container can
#     happily decide it may use 8 GB and get OOM-killed by Docker. This ties
#     the heap to the container's actual allowance instead.
#   urandom — the JVM can block on startup waiting for entropy from
#     /dev/random on a freshly-booted container with little entropy pooled.
#     Since this app generates a lot of keys, that stall is very noticeable.
ENV JAVA_OPTS="-XX:MaxRAMPercentage=75 -Djava.security.egd=file:/dev/./urandom"

# Exec form via sh -c so $JAVA_OPTS is expanded by the shell.
ENTRYPOINT ["sh", "-c", "exec java $JAVA_OPTS -jar app.jar"]
