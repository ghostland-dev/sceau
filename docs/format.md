---
layout: default
title: Format
description: "Spécification du conteneur sceau, version 1."
---

# Format

Cette page spécifie le conteneur de la version 1. Un lecteur refuse une version ou une suite qu'il ne connaît pas. Les entiers de plusieurs octets sont en gros-boutiste.

## En-tête

| Champ | Taille | Contenu |
| --- | --- | --- |
| magie | 5 | les octets `SCEAU` |
| version | 1 | `1` |
| suite | 1 | `1` ou `2` |
| chiffré ML-KEM | 1088 ou 1568 | encapsulation vers la clé publique du destinataire |
| clé éphémère | 97 | point P-384 non compressé, `04`, puis X, puis Y |
| sel | 16 | octets aléatoires |
| taille de bloc | 4 | entier compris entre 4096 et 16777216 |

Cette version écrit toujours 65536 comme taille de bloc. Le champ est authentifié avec le reste de l'en-tête.

Pour la suite 1, ML-KEM-768, l'en-tête occupe 1212 octets :

| Décalage | Taille | Champ |
| --- | --- | --- |
| 0 | 5 | magie |
| 5 | 1 | version |
| 6 | 1 | suite |
| 7 | 1088 | chiffré ML-KEM |
| 1095 | 97 | clé éphémère |
| 1192 | 16 | sel |
| 1208 | 4 | taille de bloc |

Pour la suite 2, le chiffré ML-KEM-1024 fait 1568 octets. L'en-tête occupe 1692 octets. Les champs qui suivent le chiffré sont décalés de 480 octets.

L'en-tête complet est la donnée associée de chaque bloc AES-GCM.

## Blocs

Le corps est une suite de blocs AES-256-GCM. Le clair d'un bloc contient au plus autant d'octets que la taille annoncée. Le dernier bloc peut être plus court, y compris vide. Il y a toujours au moins un bloc : un message vide produit un tag de 16 octets et rien d'autre.

Le tag fait 16 octets. Il suit le chiffré du bloc, comme le prévoit AES-GCM.

## Nonce

Le nonce fait 12 octets.

| Octets | Contenu |
| --- | --- |
| 0 à 2 | nuls |
| 3 à 10 | numéro du bloc, à partir de 0 |
| 11 | `1` si le bloc est le dernier, sinon `0` |

Un bloc qui n'est pas marqué comme dernier alors que le fichier s'arrête, un bloc supplémentaire, ou deux blocs échangés, échoue à l'authentification.

## Clé de message

HKDF-SHA-384, RFC 5869. La sortie fait 32 octets : c'est la clé AES-256.

Le secret d'entrée est la concaténation, sans séparateur, de :

- 32 octets, le secret partagé ML-KEM ;
- 48 octets, la coordonnée X du point ECDH P-384.

Le sel HKDF est le sel de 16 octets porté par l'en-tête.

Le contexte commence par les sept octets ASCII `sceau v1`. Cinq champs suivent. Chacun est précédé de sa longueur, sur deux octets :

1. le nom de la suite, en ASCII ;
2. le chiffré ML-KEM ;
3. la clé éphémère P-384 ;
4. la clé d'encapsulation ML-KEM du destinataire ;
5. la clé publique P-384 du destinataire.

Les noms de suite font partie du format :

- suite 1 : `MLKEM768+P384+HKDF-SHA384+AES256GCM`
- suite 2 : `MLKEM1024+P384+HKDF-SHA384+AES256GCM`

ML-KEM-768 prend une clé d'encapsulation de 1184 octets et produit un chiffré de 1088 octets. ML-KEM-1024 utilise 1568 octets pour les deux. Le secret partagé fait 32 octets dans les deux cas (FIPS 203). La graine secrète ML-KEM, `d` puis `z`, fait 64 octets.

Un chiffré ML-KEM de la bonne longueur mais par ailleurs invalide ne fait pas échouer la décapsulation : FIPS 203 renvoie alors un autre secret. AES-GCM rejette le fichier.

## Clés

Une clé tient dans un seul bloc PEM. Les octets qui suivent le bloc, une fois les espaces retirés, sont refusés.

Clé publique, type `SCEAU PUBLIC KEY` :

```
suite (1 octet), clé d'encapsulation ML-KEM, point P-384 (97 octets)
```

Clé privée, type `SCEAU PRIVATE KEY` :

```
suite (1 octet), graine ML-KEM (64 octets), scalaire P-384 (48 octets)
```

La clé privée de ce format n'est pas chiffrée.

## Hors du conteneur

Le nom du fichier n'est pas authentifié. Le conteneur ne porte ni signature de l'expéditeur, ni identité, ni date.
