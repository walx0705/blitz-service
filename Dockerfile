FROM golang:1.26-bookworm AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY main.go ./
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/journal-service .
FROM debian:bookworm-slim
RUN useradd -m -u 10001 journal
COPY --from=build /out/journal-service /usr/local/bin/journal-service
USER journal
EXPOSE 3000
CMD ["/usr/local/bin/journal-service"]
