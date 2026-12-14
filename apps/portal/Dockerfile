FROM docker.io/library/node:22-alpine AS builder

WORKDIR /app
COPY package.json ./
RUN npm install --no-audit --no-fund

COPY . .
RUN npm run build

FROM docker.io/library/nginx:1.27-alpine

RUN adduser -D -u 10001 -H appuser \
  && mkdir -p /tmp /var/cache/nginx \
  && chown -R appuser:appuser /tmp /var/cache/nginx /usr/share/nginx/html

COPY nginx.conf /etc/nginx/nginx.conf
COPY --from=builder /app/dist /usr/share/nginx/html

USER appuser

EXPOSE 3000

HEALTHCHECK --interval=10s --timeout=3s --start-period=5s --retries=3 \
  CMD ["wget", "-q", "-O", "/dev/null", "http://127.0.0.1:3000/healthz"]

CMD ["nginx", "-g", "daemon off;"]
