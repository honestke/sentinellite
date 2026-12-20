# syntax=docker/dockerfile:1
FROM golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/ ./cmd/... && mkdir -p /empty/logs

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/sentinel /out/sentinel-agent /out/loggen /usr/local/bin/
# Owned by the runtime user so a fresh volume mounted here is writable (demo log generator).
COPY --from=build --chown=65532:65532 /empty/logs /logs
USER nonroot:nonroot
EXPOSE 8443 6514
ENTRYPOINT ["/usr/local/bin/sentinel"]
CMD ["serve", "-config", "/etc/sentinel/sentinel.yml"]
