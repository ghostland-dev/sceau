---
layout: default
title: Utilisation
description: "Compiler sceau, générer une clé, chiffrer et déchiffrer."
---

# Utilisation

Go 1.24 ou plus récent. Le module n'a pas de dépendance hors de la bibliothèque standard.

## Installer

Depuis les sources du dépôt :

```
go build -o sceau ./cmd/sceau
```

Depuis le module :

```
go install github.com/ghostland-dev/sceau/cmd/sceau@v0.1.0
```

## Générer une clé

```
sceau keygen -out alice
sceau keygen -suite 2 -out alice
```

| Fichier | Contenu | Permissions |
| --- | --- | --- |
| `alice.pub` | clé publique | `0644` |
| `alice.key` | clé privée, en clair | `0600` |

La commande s'arrête si `alice.pub` ou `alice.key` existe déjà. Le fichier privé n'est pas chiffré : le protéger au repos reste à la charge de l'utilisateur. Voir le [modèle de menace](menace.md).

## Chiffrer et déchiffrer

```
sceau encrypt -pub alice.pub -in note.txt -out note.sceau
sceau decrypt -key alice.key -in note.sceau -out note.txt
```

Sans `-in`, sceau lit l'entrée standard. Sans `-out`, il écrit sur la sortie standard.

```
sceau encrypt -pub alice.pub < note.txt > note.sceau
```

`-in` et `-out` ne peuvent pas désigner le même fichier.

Quand `-out` est un chemin de fichier, l'écriture passe par un fichier temporaire du même répertoire. Ce fichier n'est renommé qu'une fois l'opération terminée. Un déchiffrement rejeté ne remplace pas la destination. Un arrêt au milieu de l'écriture peut laisser un fichier dont le nom commence par `.sceau-`.

Ce n'est pas le cas de la sortie standard : les blocs déjà authentifiés y sont écrits même si un bloc suivant est rejeté. Le clair n'est complet que si la commande se termine avec le code 0.

Le fichier créé par `-out` reçoit les permissions `0600`.

Le suffixe `.sceau` est une convention. Le format est reconnu à sa magie `SCEAU`, pas au nom du fichier. La disposition des octets est spécifiée dans [Format](format.md).

## Codes de retour

| Code | Sens |
| --- | --- |
| 0 | l'opération a réussi |
| 1 | erreur de lecture, d'écriture, de clé ou d'authentification |
| 2 | commande ou arguments incorrects |

`sceau version` écrit le numéro de version sur la sortie standard.

## Tester

```
go test ./...
```
