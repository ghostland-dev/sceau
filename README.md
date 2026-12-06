# sceau

`sceau` chiffre un fichier pour une clé publique. La clé de message vient d'un échange hybride, ML-KEM et ECDH P-384, et le contenu est chiffré par blocs avec AES-256-GCM.

Les primitives sont celles de la bibliothèque standard Go. Le format est versionné : une suite nouvelle ne rend pas les anciens fichiers illisibles.

> Prototype, non audité. Ne pas l'utiliser pour protéger des données réelles.

## Compiler

Go 1.24 ou plus récent.

```
go build -o sceau ./cmd/sceau
```

```
go install github.com/ghostland-dev/sceau/cmd/sceau@v0.1.0
```

## Commandes

```
sceau keygen -out alice
sceau encrypt -pub alice.pub -in note.txt -out note.sceau
sceau decrypt -key alice.key -in note.sceau -out note.txt
```

La suite 1, par défaut, est ML-KEM-768 et P-384. La suite 2 est ML-KEM-1024 et P-384. `alice.key` est la clé privée, en clair, avec les permissions `0600`.

`-in` et `-out` sont facultatives. L'option absente correspond à l'entrée standard ou à la sortie standard.

## Documentation

Manuel, format et modèle de menace : <https://ghostland-dev.github.io/sceau/>.

Les sources de ces pages sont dans [`docs/`](docs/). La page de manuel est [`doc/sceau.1`](doc/sceau.1).

## Tests

```
go test ./...
```

## Licence

[MIT](LICENSE).
