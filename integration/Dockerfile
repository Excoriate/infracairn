FROM --platform=$BUILDPLATFORM golang:1.27.5-bookworm@sha256:d4287285014a0f2664e06158c254c19ac707abbdc2120e66cf6a5b6b6d29ed8f AS build

WORKDIR /src
ENV GOTOOLCHAIN=local
COPY go.mod go.sum ./
RUN go mod download && go mod verify
COPY cmd/ cmd/
COPY internal/ internal/
ARG TARGETOS TARGETARCH
RUN --network=none --mount=type=cache,target=/root/.cache/go-build \
    export CGO_ENABLED=0 GOOS="$TARGETOS" GOARCH="$TARGETARCH" \
    && go build -mod=readonly -trimpath -buildvcs=false -o /infracairn ./cmd/infracairn \
    && go test -c -mod=readonly -trimpath -buildvcs=false -o /infracairn-cold-restore.test ./cmd/infracairn

FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016 AS stock-tools

RUN apt-get update \
    && apt-get install -y --no-install-recommends gnupg openssl \
    && rm -rf /var/lib/apt/lists/*
COPY tools/terraform tools/tofu /usr/local/bin/
COPY integration/fixtures.py integration/run.py /suite/
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
USER 65534:65534
ENTRYPOINT ["python3", "/suite/run.py", "/usr/local/bin/infracairn"]

FROM stock-tools AS candidate-wire
COPY --chmod=0555 tools/infracairn /usr/local/bin/infracairn

FROM stock-tools AS source-wire
COPY --from=build /infracairn /usr/local/bin/infracairn
COPY --from=build /infracairn-cold-restore.test /usr/local/bin/infracairn-cold-restore.test
