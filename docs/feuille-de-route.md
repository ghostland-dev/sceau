---
layout: default
title: Feuille de route
description: "Ce qui est implémenté dans sceau, et ce qui ne l'est pas."
---

# Feuille de route

## En place

- échange hybride, ML-KEM-768 ou ML-KEM-1024, et ECDH P-384
- HKDF-SHA-384, lié au chiffré et aux clés publiques
- blocs AES-256-GCM, format portant une version et une suite
- commandes `keygen`, `encrypt` et `decrypt`
- tests d'aller-retour, d'altération, de troncature et de mauvaise clé

## Prévu

- chiffrer la clé privée avec un mot de passe, Argon2id
- signer les fichiers, avec ML-DSA et SLH-DSA, pour exiger à la fois l'hypothèse des réseaux et celle du hachage
- plusieurs destinataires dans un même conteneur
- vecteurs de test publiés à part du code, et un fuzz plus long de l'analyse de l'en-tête
- une suite HQC, le jour où un standard la fixe

## Après une relecture externe

- ré-encapsuler un fichier vers une autre suite sans rechiffrer le contenu
- retirer une suite cassée en publiant un nouvel identifiant, sans réécrire les fichiers des suites encore acceptées

Le format actuel n'a pas été relu par un tiers. Jusque-là, les identifiants 1 et 2 restent ceux décrits dans le [format](format.md).
