# Static sceau binary. The image does not contain a key.
# Mount keys and files at run time, and pass --user as their owner.
# The default user is nonroot (uid 65532), which cannot read a mode 0600 key
# owned by someone else.

FROM golang:1.24-bookworm AS build

WORKDIR /src
COPY go.mod ./
COPY doc.go format.go kdf.go keys.go stream.go suites.go ./
COPY cmd ./cmd

ENV CGO_ENABLED=0
RUN go build -trimpath -o /out/sceau ./cmd/sceau

FROM gcr.io/distroless/static-debian12:nonroot

COPY --from=build /out/sceau /sceau
USER nonroot:nonroot
ENTRYPOINT ["/sceau"]
