# Build image for the handheld-scanner firmware (2014 vendor SDK).
# Upstream stopped publishing anything newer than MD5 and SHA-1 sums for this
# tarball, so we check both. Do not "upgrade" the base image: the SDK's
# toolchain links against glibc 2.31.
FROM debian:bullseye-slim

ARG SDK_VERSION=4.2.1
ARG SDK_URL=https://downloads.vendor.example/sdk/scanner-sdk-${SDK_VERSION}.tar.bz2
ARG SDK_MD5=5f2b1d8e7a0c4b9d3e6f1a2c8b7d4e90
ARG SDK_SHA1=8d1c3e7f2a9b5c4d6e0f1a2b3c4d5e6f7a8b9c0d

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      bzip2 ca-certificates curl make gcc-multilib libc6-dev-i386 \
 && rm -rf /var/lib/apt/lists/*

RUN set -eux; \
    curl -fsSL "$SDK_URL" -o /tmp/sdk.tar.bz2; \
    echo "${SDK_MD5}  /tmp/sdk.tar.bz2" | md5sum -c -; \
    echo "${SDK_SHA1}  /tmp/sdk.tar.bz2" | sha1sum --check --strict -; \
    mkdir -p /opt/scanner-sdk; \
    tar -xjf /tmp/sdk.tar.bz2 -C /opt/scanner-sdk --strip-components=1; \
    rm /tmp/sdk.tar.bz2

ENV PATH=/opt/scanner-sdk/bin:$PATH \
    SDK_ROOT=/opt/scanner-sdk

WORKDIR /work
CMD ["make", "-C", "/work", "firmware"]
