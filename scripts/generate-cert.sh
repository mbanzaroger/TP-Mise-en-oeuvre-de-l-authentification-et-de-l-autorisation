#!/bin/sh
# Génère un certificat auto-signé (valable 1 an) pour le développement.
# Usage : sh scripts/generate-cert.sh [dossier_de_sortie]   (défaut : certs/)
# En production, utiliser un certificat d'une autorité reconnue (ex. Let's Encrypt).
set -e
OUT="${1:-certs}"
mkdir -p "$OUT"
openssl req -x509 -nodes -newkey rsa:2048 -sha256 -days 365 \
  -keyout "$OUT/key.pem" -out "$OUT/cert.pem" \
  -subj "/C=FR/O=TP RBAC/CN=localhost" \
  -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" \
  -addext "basicConstraints=critical,CA:FALSE" \
  -addext "keyUsage=critical,digitalSignature,keyEncipherment" \
  -addext "extendedKeyUsage=serverAuth" 2>/dev/null
chmod 600 "$OUT/key.pem"
echo "Certificat : $OUT/cert.pem"
echo "Clé privée : $OUT/key.pem"
openssl x509 -in "$OUT/cert.pem" -noout -subject -dates
