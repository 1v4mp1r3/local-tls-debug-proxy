FROM golang:1.24-alpine AS build
WORKDIR /src
COPY go.mod ./
COPY . .
RUN go test ./... && go build -ldflags="-s -w" -o /out/tlsdbg ./cmd/tlsdbg

FROM alpine:3.22
RUN adduser -D -H tlsdbg
USER tlsdbg
COPY --from=build /out/tlsdbg /usr/local/bin/tlsdbg
ENTRYPOINT ["tlsdbg"]

