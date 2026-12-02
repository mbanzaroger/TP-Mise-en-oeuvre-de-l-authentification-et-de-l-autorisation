#!/usr/bin/env bash
# Démontre le renouvellement : force cert-manager à réémettre le certificat
# et montre que le numéro de série et les dates changent sans interruption.
set -uo pipefail
serial() { echo | openssl s_client -connect 127.0.0.1:9443 -servername rbac.localhost 2>/dev/null | openssl x509 -noout -serial -dates; }
echo "=== Avant"; serial
echo; echo "=== Suppression du secret rbac-tls : cert-manager doit le recréer"
kubectl -n rbac-tp delete secret rbac-tls
sleep 3
kubectl -n rbac-tp wait certificate/rbac-tls --for=condition=Ready --timeout=60s
sleep 5   # Traefik recharge le nouveau certificat
echo; echo "=== Après"; serial
echo; kubectl -n rbac-tp get certificaterequest
echo; echo "Renouvellement automatique : toutes les heures (duration 2h, renewBefore 1h)."
echo "Pour l'observer en direct : kubectl -n rbac-tp get certificate rbac-tls -w"
