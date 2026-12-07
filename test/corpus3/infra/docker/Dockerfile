FROM debian:bookworm-slim AS fetch
ARG GRAFT_VERSION=1.9.4
ARG GRAFT_SHA256=0b1c6e5d3f1d2a9c0a7e4d5c8f2b1a6e3d9c7f4b5a8e2d1c0b9a8f7e6d5c4b3a

RUN apt-get update && apt-get install -y --no-install-recommends curl ca-certificates \
    && rm -rf /var/lib/apt/lists/*

RUN curl -fsSL -o /tmp/graft.tgz \
      "https://releases.example.com/graft/graft-${GRAFT_VERSION}-linux-amd64.tgz" \
 && echo "${GRAFT_SHA256}  /tmp/graft.tgz" | sha256sum -c - \
 && tar -xzf /tmp/graft.tgz -C /usr/local/bin graft

FROM debian:bookworm-slim
COPY --from=fetch /usr/local/bin/graft /usr/local/bin/graft
USER nobody
ENTRYPOINT ["graft"]
