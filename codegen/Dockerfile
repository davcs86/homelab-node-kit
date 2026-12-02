# Build from the repository root: docker build -f codegen/Dockerfile -t nodekit-codegen .
FROM golang:1.27.4-trixie@sha256:0265811751813d84b20ece57dc7af6c2f9832595c5e8dc3d138f05aca9f9bf28 AS build
ENV CGO_ENABLED=0 GOBIN=/out GOTOOLCHAIN=local
RUN go install github.com/bufbuild/buf/cmd/buf@v1.75.0 \
 && go install google.golang.org/protobuf/cmd/protoc-gen-go@v1.36.12 \
 && go install connectrpc.com/connect/cmd/protoc-gen-connect-go@v1.21.1
WORKDIR /src/go
COPY go/go.mod go/go.sum ./
RUN go mod download
COPY go/ ./
RUN go build -trimpath -o /out/protoc-gen-nodekit ./cmd/protoc-gen-nodekit

# protoc-gen-es runs on Node; its version and dependencies are pinned by codegen/package-lock.json.
FROM node:24.22.3-trixie-slim@sha256:4d00acb4bcc42c454c4eb801526f7ad7f772ea3bd4fd168c5cc2e384abcbb9d4
WORKDIR /opt/protoc-gen-es
COPY codegen/package.json codegen/package-lock.json ./
RUN npm ci --ignore-scripts --no-audit --no-fund
COPY --from=build /out/ /usr/local/bin/
# buf (Go) reads the system CA bundle to reach buf.build; the slim image has none.
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
ENV HOME=/tmp PATH=/opt/protoc-gen-es/node_modules/.bin:$PATH
USER 10001:10001
WORKDIR /workspace
ENTRYPOINT ["buf"]
