---
layout: default
title: Modèle de menace
description: "Ce que le format sceau couvre, et ce qu'il laisse de côté."
---

# Modèle de menace

## Adversaires retenus

**Enregistrement, puis déchiffrement différé.** L'adversaire conserve les fichiers et dispose plus tard d'un calculateur quantique capable de résoudre le problème d'ECDH sur P-384. ML-KEM couvre ce cas tant que ses hypothèses tiennent.

**Casse d'une seule famille.** L'adversaire sait attaquer les réseaux euclidiens, ou les courbes elliptiques, mais pas les deux. La clé AES est dérivée des deux secrets partagés. Un seul des deux ne permet pas de la recalculer.

**Modification du fichier.** Octet changé, fichier coupé, bloc déplacé, octets ajoutés. AES-GCM, le numéro de bloc et le drapeau de dernier bloc rejettent ces cas. L'en-tête entier est authentifié comme donnée associée.

## Hors périmètre

**Qui a écrit le fichier.** Toute personne qui a la clé publique peut produire un conteneur que la clé privée acceptera. Rien n'identifie l'expéditeur.

**La clé privée au repos.** Elle est écrite en clair. `keygen` se limite aux permissions `0600`.

**Les canaux auxiliaires.** Le programme utilise la bibliothèque standard, sans mesure supplémentaire sur le temps d'exécution ou les caches.

**Une machine compromise.** Qui lit la mémoire ou le disque de la machine lit la clé et le clair.

**La longueur.** La taille du conteneur donne la taille du clair, au tag et au découpage en blocs près.

**Une sortie incomplète.** La bibliothèque écrit chaque bloc dès qu'il est authentifié. Si un bloc plus loin échoue, elle ne reprend pas ce qui a déjà été écrit. La commande, lorsqu'elle vise un fichier, ne publie ce fichier qu'après un succès complet. La sortie standard ne donne pas cette garantie.

## Hypothèses

Les paquets `crypto/mlkem`, `crypto/ecdh`, `crypto/hkdf` et `crypto/aes` de Go suivent leurs spécifications.

Chaque fichier tire une clé AES nouvelle : sel aléatoire, clé éphémère nouvelle, encapsulation ML-KEM nouvelle.
