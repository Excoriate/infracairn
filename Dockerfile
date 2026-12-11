FROM --platform=$BUILDPLATFORM node:26.15.0-bookworm-slim@sha256:4a5807762790d6e489c993634938788d597859e636be4c5219f4f3690119ba2f AS web-build
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
RUN npm ci --ignore-scripts --no-audit --no-fund
COPY web/ ./
RUN --network=none npm run build

FROM --platform=$BUILDPLATFORM golang:1.26.12-bookworm@sha256:3b99e9aac875be108f84977411858dff8155b1ee26f154a4c025139f7b3353ff AS go-build
ARG TARGETOS
ARG TARGETARCH
ARG VERSION=dev
WORKDIR /src
ENV GOTOOLCHAIN=local
COPY go.mod go.sum ./
RUN go mod download && go mod verify
COPY cmd/ cmd/
COPY internal/ internal/
COPY deploy/container/health/ deploy/container/health/
RUN --network=none mkdir -p /out/state \
    && touch /out/state/.infracairn-data \
    && CGO_ENABLED=0 GOOS="${TARGETOS}" GOARCH="${TARGETARCH}" go build -mod=readonly -trimpath -buildvcs=false \
        -ldflags "-s -w -X github.com/Excoriate/infracairn/internal/cli.Version=${VERSION}" -o /out/infracairn ./cmd/infracairn \
    && CGO_ENABLED=0 GOOS="${TARGETOS}" GOARCH="${TARGETARCH}" go build -mod=readonly -trimpath -buildvcs=false \
        -ldflags "-s -w" -o /out/infracairn-health ./deploy/container/health \
    && CGO_ENABLED=0 GOOS="${TARGETOS}" GOARCH="${TARGETARCH}" go list -mod=readonly -deps -json \
        ./cmd/infracairn ./deploy/container/health > /out/go-packages.json \
    && go version -m -json /out/infracairn > /out/infracairn-buildinfo.json \
    && go version -m -json /out/infracairn-health > /out/infracairn-health-buildinfo.json

FROM --platform=$BUILDPLATFORM python:3.12.16-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64 AS dependency-inventory
ARG TARGETOS
ARG TARGETARCH
WORKDIR /collector
COPY release/build.py release/common.py release/oci.py release/oci_notices.py ./
RUN --network=none --mount=type=bind,from=go-build,target=/inputs/go \
    --mount=type=bind,from=web-build,source=/src/web,target=/inputs/web \
    python3 -B oci_notices.py --go /inputs/go --web /inputs/web \
        --target "${TARGETOS}-${TARGETARCH}" --output /inventory

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
ARG VERSION=dev
LABEL org.opencontainers.image.title="InfraCairn" \
      org.opencontainers.image.source="https://github.com/Excoriate/infracairn" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.version="${VERSION}"
COPY --from=go-build /out/infracairn /usr/local/bin/infracairn
COPY --from=go-build /out/infracairn-health /usr/local/bin/infracairn-health
COPY --from=go-build --chown=65532:65532 /out/state/ /var/lib/infracairn/
COPY --from=web-build /src/web/dist/ /opt/infracairn/web/
COPY LICENSE /usr/share/licenses/infracairn/LICENSE
COPY --from=dependency-inventory /inventory/licenses/ /usr/share/licenses/infracairn/
COPY --from=dependency-inventory /inventory/dependencies.json /inventory/web-dependencies.json /usr/share/infracairn/
ENV INFRACAIRN_LISTEN=:8080 \
    INFRACAIRN_DATA_DIR=/var/lib/infracairn \
    INFRACAIRN_WEB_ROOT=/opt/infracairn/web
WORKDIR /var/lib/infracairn
USER 65532:65532
EXPOSE 8080
HEALTHCHECK --interval=10s --timeout=3s --start-period=20s --retries=3 CMD ["/usr/local/bin/infracairn-health"]
ENTRYPOINT ["/usr/local/bin/infracairn"]
CMD ["serve"]
