# Stack pinning fixture
# FLAG: container-golang-image-before-1.24
FROM golang:1.23-alpine AS build
RUN go build -o /app ./cmd/app

# FLAG: container-base-image-openssl-before-3.5
FROM debian:bookworm-slim AS legacy
FROM alpine:3.22
FROM nginx:1.29
FROM ${BASE_IMAGE}
COPY --from=build /app /app
