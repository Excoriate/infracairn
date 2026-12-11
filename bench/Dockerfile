FROM golang:1.26.12-bookworm@sha256:3b99e9aac875be108f84977411858dff8155b1ee26f154a4c025139f7b3353ff AS build

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download && go mod verify
COPY cmd/ cmd/
COPY internal/ internal/
COPY bench/*.go bench/
RUN --network=none --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 go build -mod=readonly -trimpath -buildvcs=false -o /infracairn ./cmd/infracairn \
    && CGO_ENABLED=0 go build -mod=readonly -trimpath -buildvcs=false -o /catalog-bench ./bench

FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016
COPY --from=build /infracairn /catalog-bench /
USER 65534:65534
ENTRYPOINT ["/catalog-bench", "--binary", "/infracairn"]
