---
layout: default
title: sceau
description: "Chiffrement de fichiers hybride, ML-KEM et ECDH P-384."
---

# sceau

`sceau` chiffre un fichier pour une clé publique. La clé de message est établie par ML-KEM et par ECDH sur P-384, puis le contenu est chiffré par blocs avec AES-256-GCM.

Les primitives sont celles de la bibliothèque standard Go. Le format porte une version et un identifiant de suite, pour qu'une suite nouvelle ne rende pas les anciens fichiers illisibles.

> Prototype, non audité. Ne pas l'utiliser pour protéger des données réelles.

## Suites

| Suite | Échange de clé | Dérivation | Chiffrement |
| --- | --- | --- | --- |
| 1 | ML-KEM-768, ECDH P-384 | HKDF-SHA-384 | AES-256-GCM, blocs de 64 Kio |
| 2 | ML-KEM-1024, ECDH P-384 | HKDF-SHA-384 | AES-256-GCM, blocs de 64 Kio |

La suite 1 est celle que `keygen` choisit si `-suite` est absente. La suite 2 passe à ML-KEM-1024. La courbe reste P-384.

## Pages

- [Utilisation](utilisation.md)
- [Format](format.md)
- [Modèle de menace](menace.md)
- [Feuille de route](feuille-de-route.md)

Le code est publié sur [GitHub](https://github.com/ghostland-dev/sceau).
