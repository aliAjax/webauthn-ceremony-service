FROM golang:1.23 AS build
WORKDIR /src
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o /out/webauthn-service ./cmd/webauthn-service
FROM gcr.io/distroless/static-debian12
COPY --from=build /out/webauthn-service /webauthn-service
EXPOSE 8080
ENTRYPOINT ["/webauthn-service"]
