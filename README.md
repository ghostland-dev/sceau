<img src="docs/assets/logo.svg" width="52" height="57" alt="">

# sceau

`sceau` encrypts a file to a public key. The message key comes from a hybrid exchange, ML-KEM and ECDH P-384, and the payload is encrypted in chunks with AES-256-GCM.

The primitives are those of the Go standard library. The format carries a version and a suite identifier, so a new suite does not make old files unreadable.

> Unaudited prototype. Do not use it to protect real data.

## Build

Go 1.27 or later.

```
go build -o sceau ./cmd/sceau
```

```
go install github.com/ghostland-dev/sceau/cmd/sceau@v0.2.0
```

Downloads for 0.2.0, with [SHA256SUMS](https://github.com/ghostland-dev/sceau/releases/download/v0.2.0/SHA256SUMS):

| System | amd64 | arm64 |
| --- | --- | --- |
| Linux | [tar.gz](https://github.com/ghostland-dev/sceau/releases/download/v0.2.0/sceau_0.2.0_linux_amd64.tar.gz) | [tar.gz](https://github.com/ghostland-dev/sceau/releases/download/v0.2.0/sceau_0.2.0_linux_arm64.tar.gz) |
| macOS | [tar.gz](https://github.com/ghostland-dev/sceau/releases/download/v0.2.0/sceau_0.2.0_darwin_amd64.tar.gz) | [tar.gz](https://github.com/ghostland-dev/sceau/releases/download/v0.2.0/sceau_0.2.0_darwin_arm64.tar.gz) |
| Windows | [zip](https://github.com/ghostland-dev/sceau/releases/download/v0.2.0/sceau_0.2.0_windows_amd64.zip) | [zip](https://github.com/ghostland-dev/sceau/releases/download/v0.2.0/sceau_0.2.0_windows_arm64.zip) |

`make dist` builds the same archives into `dist/`.

## Commands

```
sceau keygen -out alice
sceau encrypt -pub alice.pub -in note.txt -out note.sceau
sceau decrypt -key alice.key -in note.sceau -out note.txt
```

Suite 1, the default, is ML-KEM-768 and P-384. Suite 2 is ML-KEM-1024 and P-384. `alice.key` is the private key in the clear, mode `0600`.

`-in` and `-out` are optional. A missing option means standard input or standard output.

## Documentation

Why it exists, the manual, the byte layout, and the field-by-field check: <https://ghostland-dev.github.io/sceau/>.

The same pages are in [`docs/`](docs/). The man page is [`doc/sceau.1`](doc/sceau.1).

A library call, a shell check, and a static image are in [`examples/`](examples/) and the [`Dockerfile`](Dockerfile). The procedure is [Integrating](docs/integrating.md).

## Tests

```
go test ./...
```

## Author

Ismail Mouyahada designed and wrote sceau.
[LinkedIn](https://www.linkedin.com/in/ismail-mouyahada/).

## License

[MIT](LICENSE).
