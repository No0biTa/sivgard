FROM docker.io/library/golang:1.25-alpine AS builder

WORKDIR /src
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -mod=vendor -trimpath -ldflags="-s -w" -o /out/control-plane ./cmd/control-plane

FROM docker.io/library/alpine:3.21

RUN adduser -D -u 10001 -H appuser
WORKDIR /app
COPY --from=builder /out/control-plane /app/control-plane

USER appuser

ENV CONTROL_PLANE_PORT=8080
EXPOSE 8080

HEALTHCHECK --interval=10s --timeout=3s --start-period=5s --retries=3 \
  CMD ["wget", "-q", "-O", "/dev/null", "http://127.0.0.1:8080/healthz"]

ENTRYPOINT ["/app/control-plane"]
