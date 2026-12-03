# Separate metadata-only engine image. The accepted CF runtime is not replaced.
ARG BASE_IMAGE=onecdb2src-cfe-base:cf-389afccd9cca
FROM ${BASE_IMAGE}
LABEL org.opencontainers.image.title="1CDB2SRC CFE metadata engine"
LABEL org.opencontainers.image.source="https://github.com/Stakkkkk/1CDB2SRC"
COPY --chmod=0555 ibcmd-rs /engine/ibcmd-rs
ENTRYPOINT ["/engine/ibcmd-rs"]
