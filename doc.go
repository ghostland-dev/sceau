// Package sceau chiffre des flux pour une clé publique hybride.
//
// L'échange de clé combine ML-KEM (FIPS 203) et ECDH sur la courbe P-384.
// HKDF-SHA-384 (RFC 5869) mélange les deux secrets partagés. Le contenu est
// ensuite chiffré par blocs avec AES-256-GCM. Les primitives viennent de la
// bibliothèque standard.
//
// Le format porte un numéro de version et un identifiant de suite. Ajouter
// une suite ne change pas les fichiers déjà écrits. La disposition des octets
// est dans docs/format.md du dépôt.
//
// Ce module n'a pas été audité.
package sceau
