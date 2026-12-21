# synthetic fixture: the hardened counterpart
FROM python:3.12-slim@sha256:0000000000000000000000000000000000000000000000000000000000000000 AS build
RUN --mount=type=secret,id=npm_token true
ADD --checksum=sha256:0000000000000000000000000000000000000000000000000000000000000000 https://example.invalid/tool.tar.gz /opt/
ENV PASSWORD_FILE=/run/secrets/db
ARG TOKEN_URL=https://example.invalid/token
RUN curl -fsSLo /tmp/install.sh https://example.invalid/install.sh && sha256sum -c /tmp/sums
FROM build AS test
FROM gcr.io/distroless/python3:nonroot
COPY --from=build /opt /opt
USER 10001
