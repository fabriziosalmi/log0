# syntax=docker/dockerfile:1

# The published image: the binaries of the release, for each platform. Built by the release
# workflow; to build from source, use the Dockerfile at the root of the repository.
FROM gcr.io/distroless/cc-debian12:nonroot

ARG TARGETARCH

LABEL org.opencontainers.image.title="log0" \
      org.opencontainers.image.description="Single-node, NVMe-first, log-shaped data search engine" \
      org.opencontainers.image.source="https://github.com/fabriziosalmi/log0" \
      org.opencontainers.image.licenses="Apache-2.0"

COPY ${TARGETARCH}/log0 /usr/local/bin/log0
COPY ${TARGETARCH}/LICENSE ${TARGETARCH}/NOTICE /usr/share/doc/log0/
COPY --chown=65532:65532 data /data

VOLUME ["/data"]

EXPOSE 9420/tcp 5514/udp

USER 65532:65532

ENTRYPOINT ["/usr/local/bin/log0"]
CMD ["serve", "--db", "/data", "--listen", "0.0.0.0:9420", "--syslog-udp", "0.0.0.0:5514"]
