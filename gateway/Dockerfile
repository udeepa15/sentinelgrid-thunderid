# syntax=docker/dockerfile:1

# --- Build Stage ---
FROM golang:1.24-alpine AS builder

WORKDIR /src
RUN apk add --no-cache ca-certificates

COPY go.mod ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
    go build -trimpath -ldflags="-s -w" -o /out/sentinelgrid-gateway ./cmd/server

# --- Runtime Stage ---
FROM gcr.io/distroless/static-debian12:nonroot

WORKDIR /app
COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=builder /out/sentinelgrid-gateway /app/sentinelgrid-gateway

EXPOSE 8080
USER nonroot:nonroot

ENTRYPOINT ["/app/sentinelgrid-gateway"]
