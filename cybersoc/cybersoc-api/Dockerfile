# syntax=docker/dockerfile:1.7
# CyberSOC API image: build with the Maven wrapper, run on a JRE as a non-root user.
#   docker build -t cybersoc-api:local cybersoc/cybersoc-api
# Tests are NOT run here (CI runs ./mvnw verify before building images). No secret is baked in: DB_URL, DB_USERNAME,
# DB_PASSWORD and JWT_SECRET come from the environment at runtime, and startup fails fast if one is missing.

# ---- build ---------------------------------------------------------------------------------------------------------
FROM eclipse-temurin:21.0.5_11-jdk-alpine AS build
WORKDIR /src
COPY .mvn/ .mvn/
COPY mvnw pom.xml ./
RUN chmod +x mvnw && ./mvnw -B -q dependency:go-offline
COPY src/ src/
RUN ./mvnw -B -q -DskipTests package \
 && java -Djarmode=tools -jar target/cybersoc-api-*.jar extract --layers --launcher --destination /extracted

# ---- runtime -------------------------------------------------------------------------------------------------------
FROM eclipse-temurin:21.0.5_11-jre-alpine
LABEL org.opencontainers.image.title="cybersoc-api" \
      org.opencontainers.image.description="CyberSOC Enterprise API (Spring Boot)" \
      org.opencontainers.image.licenses="UNLICENSED"
RUN addgroup -S -g 10001 cybersoc && adduser -S -D -H -u 10001 -G cybersoc cybersoc
WORKDIR /app
# Layers from least to most frequently changed, so a code change only replaces the last one.
COPY --from=build /extracted/dependencies/ ./
COPY --from=build /extracted/spring-boot-loader/ ./
COPY --from=build /extracted/snapshot-dependencies/ ./
COPY --from=build /extracted/application/ ./
USER 10001:10001
ENV SPRING_PROFILES_ACTIVE=prod \
    JAVA_TOOL_OPTIONS="-XX:MaxRAMPercentage=75 -XX:+ExitOnOutOfMemoryError -Djava.security.egd=file:/dev/urandom -Djava.io.tmpdir=/tmp"
# 8080: API, /livez and /readyz.  8081: actuator (Prometheus), cluster-internal only.
EXPOSE 8080 8081
HEALTHCHECK --interval=15s --timeout=3s --start-period=60s --retries=4 \
  CMD wget -q -O /dev/null http://127.0.0.1:8080/livez || exit 1
ENTRYPOINT ["java", "org.springframework.boot.loader.launch.JarLauncher"]
