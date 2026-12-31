#######################################################
# Build the spring boot maven project
#######################################################
# Digest is the multi-arch index for this tag (registry, 2026-11-09).
FROM maven:3.9.16-amazoncorretto-21@sha256:efdf660ec74911594e2a7f642e177ffba21b741c8e848223bf41a6d0fc367692 AS mvn-build-env
LABEL maintainer="Thanasis Karampatsis <tkarabatsis@athenarc.gr>"

ENV CODE_PATH="/opt/code"
WORKDIR $CODE_PATH

COPY pom.xml $CODE_PATH/

# Pre-fetch dependencies first to improve build cache efficiency.
RUN mvn -B -ntp dependency:go-offline

COPY src/ $CODE_PATH/src

RUN mvn -B -ntp clean package

#######################################################
# Setup the running container
#######################################################
# Digest is the multi-arch index for this tag (registry, 2026-11-09).
FROM amazoncorretto:21-alpine3.24@sha256:e37320b8ccdb61ed4272edf1f3c9836ca4ea660b37f048dbb6858901d5322145

#######################################################
# Setting up timezone
#######################################################
ENV TZ=Etc/GMT
RUN ln -snf /usr/share/zoneinfo/$TZ /etc/localtime && echo $TZ > /etc/timezone

#######################################################
# Setting up environment
#######################################################
ENV SERVICE="platform-backend"
ENV FEDERATION="default"
ENV LOG_LEVEL="INFO"
ENV FRAMEWORK_LOG_LEVEL="INFO"

WORKDIR /opt

# Minimum Alpine 3.24 versions. Alpine removes a package version once a newer one
# is out, so an exact pin (=) breaks the build. The base image still ships older,
# vulnerable versions:
# - busybox 1.37.0-r35 fixes CVE-2026-124747, CVE-2026-140044 and CVE-2026-38754.
# - openssl 3.5.9-r1 fixes CVE-2026-107496, CVE-2026-88822, CVE-2026-88823,
#   CVE-2026-95691 and CVE-2026-95692.
# - zlib 1.4-r0 fixes CVE-2026-4738.
RUN apk add --no-cache \
    "busybox>=1.37.0-r35" \
    "libcrypto3>=3.5.9-r1" \
    "libssl3>=3.5.9-r1" \
    "curl>=8.23.0-r0" \
    "zlib>=1.4-r0"

#######################################################
# Prepare the spring boot application files
#######################################################
COPY --from=mvn-build-env /opt/code/target/platform-backend.jar /usr/share/jars/

VOLUME /opt/platform/api

RUN addgroup -g 10001 appgroup && adduser -D -H -u 10001 -G appgroup appuser \
    && mkdir -p /opt/platform/api \
    && chown -R 10001:10001 /opt/platform/api /usr/share/jars

USER 10001
# Java4Shell (OpenJDK Base64 intrinsic heap corruption, x86-64 AVX-512 VBMI):
# disable the Base64 intrinsics. Flag is valid on x86-64 and arm64.
ENTRYPOINT ["java", "-XX:-UseBASE64Intrinsics", "--add-opens", "java.base/java.io=ALL-UNNAMED", "-Daeron.term.buffer.length", "-jar", "/usr/share/jars/platform-backend.jar"]
EXPOSE 8080
HEALTHCHECK --start-period=60s CMD ["sh", "-c", "set -o pipefail; curl --fail --silent --show-error http://localhost:8080/services/actuator/health | grep -q '\"status\":\"UP\"'"]
