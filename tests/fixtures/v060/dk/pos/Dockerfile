FROM python:latest AS build
ARG NPM_TOKEN
ENV DB_PASSWORD=example-not-a-secret
ADD https://example.invalid/tool.tar.gz /opt/
RUN apt-get update && \
    curl -fsSL https://example.invalid/install.sh | sh
FROM ubuntu
COPY --from=build /opt /opt
