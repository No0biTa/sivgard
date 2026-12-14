FROM docker.io/library/golang:1.25-alpine AS builder

WORKDIR /src
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -mod=vendor -trimpath -ldflags="-s -w" -o /out/gateway ./cmd/gateway

FROM docker.io/library/alpine:3.21

RUN adduser -D -u 10001 -H appuser
WORKDIR /app
COPY --from=builder /out/gateway /app/gateway

USER appuser

ENV GATEWAY_PORT=8000
EXPOSE 8000

HEALTHCHECK --interval=10s --timeout=3s --start-period=5s --retries=3 \
  CMD ["wget", "-q", "-O", "/dev/null", "http://127.0.0.1:8000/healthz"]

ENTRYPOINT ["/app/gateway"]
