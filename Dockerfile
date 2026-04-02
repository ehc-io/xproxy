FROM golang:1.24-alpine AS builder
WORKDIR /src
COPY go.mod ./
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -ldflags="-s -w" -o /web-proxy .

FROM gcr.io/distroless/static-debian12
COPY --from=builder /web-proxy /web-proxy
EXPOSE 8080 1080
ENTRYPOINT ["/web-proxy"]
