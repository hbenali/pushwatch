# UNTESTED SKETCH. Base images are pinned by digest (Dependabot's docker
# ecosystem updates them); refresh with:
#   docker buildx imagetools inspect golang:1.26-alpine --format '{{.Manifest.Digest}}'
FROM golang:1.27-alpine@sha256:70bd7ddea8b6cbe5d6943cde279d6b67feb10cc924fb9100d1d8757c1575b280 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=dev
ARG REVISION=unknown
RUN CGO_ENABLED=0 go build -trimpath \
      -ldflags "-s -w -X main.version=${VERSION} -X main.commit=${REVISION}" \
      -o /out/pushwatch ./cmd/pushwatch

# distroless "static" has no shell or package manager, and :nonroot runs as uid 65532
FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
ARG VERSION=dev
ARG REVISION=unknown
LABEL org.opencontainers.image.title="pushwatch" \
      org.opencontainers.image.description="Subscribe to container registry image pushes and get notified by email, Slack, Discord or webhook" \
      org.opencontainers.image.source="https://github.com/hbenali/pushwatch" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}"
COPY --from=build /out/pushwatch /pushwatch
USER 65532:65532
ENV PUSHWATCH_CONFIG=/etc/pushwatch/config.yaml
EXPOSE 8080
# No shell or curl in distroless: the binary probes itself.
HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD ["/pushwatch", "healthcheck"]
ENTRYPOINT ["/pushwatch"]
CMD ["serve"]
