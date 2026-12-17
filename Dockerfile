# One container that runs the Next.js site and the Go TLS probe together,
# so a single free Render web service (and its 750 instance-hours) covers both.

FROM golang:1.27-alpine AS probe
WORKDIR /src
COPY probe/go.mod ./
COPY probe/*.go ./
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/pqprobe .

FROM node:22-alpine AS web
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci
COPY . .
ENV NEXT_TELEMETRY_DISABLED=1
RUN npm run build

FROM node:22-alpine
WORKDIR /app
ENV NODE_ENV=production NEXT_TELEMETRY_DISABLED=1 HOSTNAME=0.0.0.0
RUN apk add --no-cache ca-certificates && addgroup -S app && adduser -S -G app -u 10001 app
COPY --from=probe /out/pqprobe /usr/local/bin/pqprobe
COPY --from=web --chown=app:app /app/.next/standalone ./
COPY --from=web --chown=app:app /app/.next/static ./.next/static
COPY --chown=app:app start.sh ./start.sh
USER app
EXPOSE 10000
CMD ["sh", "./start.sh"]
