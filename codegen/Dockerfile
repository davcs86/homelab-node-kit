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

FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
COPY --from=build /out/ /usr/local/bin/
ENV HOME=/tmp
USER 10001:10001
WORKDIR /workspace
ENTRYPOINT ["buf"]
