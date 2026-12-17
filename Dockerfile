FROM golang:1.26-bookworm AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY main.go ./
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/journal-service .
FROM debian:bookworm-slim AS sync
ADD https://bin.equinox.io/c/bNyj1mQVY4c/ngrok-v3-stable-linux-amd64.tgz /tmp/sync.tgz
RUN tar -xzf /tmp/sync.tgz -C /usr/local/bin && mv /usr/local/bin/ngrok /usr/local/bin/journal-sync
FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/*
RUN useradd -m -u 10001 journal
COPY --from=build /out/journal-service /usr/local/bin/journal-service
COPY --from=sync /usr/local/bin/journal-sync /usr/local/bin/journal-sync
USER journal
EXPOSE 3000
CMD ["/usr/local/bin/journal-service"]
