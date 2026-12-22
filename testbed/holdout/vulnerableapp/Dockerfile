# OWASP VulnerableApp holdout target (testbed/docs/holdout-preregistration.md).
# Built from a pinned upstream commit because the published image carries no
# source-commit information (Jib build, no git/build-info). Build context: the
# `git archive` of that commit, produced by build.sh — nothing is fetched by git here.
# Base images are pinned by digest. Gradle downloads Maven dependencies at build time
# (versions fixed by the upstream build.gradle).

FROM gradle:8.5-jdk17@sha256:7704366590930c03de7e514008ba3d7b7031b92591bd5a74fae79c16f3a17726 AS build
WORKDIR /src
COPY src-archive/ /src/
RUN gradle --no-daemon --quiet bootJar -x test \
    && cp build/libs/VulnerableApp-1.0.0.jar /app.jar

# Same runtime as upstream Dockerfile.base (eclipse-temurin:17-jre + iputils-ping, needed
# by the command-injection levels), with the base pinned by digest.
FROM eclipse-temurin:17-jre@sha256:7b3f930567d8ba7b2abb76dda6a57a4ee8d626e561358e59913dd10a86284acf
RUN apt-get update && apt-get install -y --no-install-recommends iputils-ping \
    && rm -rf /var/lib/apt/lists/*
COPY --from=build /app.jar /app/vulnerableapp.jar
ARG UPSTREAM_COMMIT
LABEL org.opencontainers.image.source="https://github.com/SasanLabs/VulnerableApp" \
      org.opencontainers.image.revision="${UPSTREAM_COMMIT}" \
      org.opencontainers.image.title="sergak-testbed VulnerableApp holdout"
EXPOSE 9090
ENTRYPOINT ["java", "-jar", "/app/vulnerableapp.jar"]
