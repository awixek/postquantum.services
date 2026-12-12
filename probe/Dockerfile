FROM golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod ./
COPY *.go ./
RUN go vet ./... && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/pqprobe .

FROM alpine:3.22
RUN apk add --no-cache ca-certificates && adduser -D -u 10001 probe
COPY --from=build /out/pqprobe /usr/local/bin/pqprobe
USER probe
ENV PORT=8080
EXPOSE 8080
CMD ["pqprobe"]
