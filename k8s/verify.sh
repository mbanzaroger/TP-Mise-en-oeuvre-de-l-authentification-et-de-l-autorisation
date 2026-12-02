#!/usr/bin/env bash
# Vérifie l'accès HTTPS et la chaîne de confiance du certificat émis par cert-manager.
set -uo pipefail
cd "$(dirname "$0")/.."
if ! kubectl get namespace rbac-tp >/dev/null 2>&1; then
  echo "L'application n'est pas encore déployée : lancez d'abord  bash k8s/deploy.sh"
  exit 1
fi
H=rbac.localhost; P=9443
R="--resolve $H:$P:127.0.0.1"
[ -f k8s/tp-root-ca.crt ] || kubectl -n cert-manager get secret tp-root-ca -o jsonpath='{.data.ca\.crt}' | base64 -d > k8s/tp-root-ca.crt

echo "=== 1. Ressources cert-manager"
kubectl get clusterissuer
kubectl -n rbac-tp get certificate rbac-tls -o wide

echo; echo "=== 2. Certificat présenté par Traefik"
echo | openssl s_client -connect 127.0.0.1:$P -servername $H 2>/dev/null \
  | openssl x509 -noout -subject -issuer -dates -ext subjectAltName

echo; echo "=== 3. Version TLS négociée"
echo | openssl s_client -connect 127.0.0.1:$P -servername $H 2>/dev/null | grep -E "^ *(Protocol|Cipher) *:"

echo; echo "=== 4. Chaîne de confiance : vérification avec la CA racine du TP (sans -k)"
curl -s $R --cacert k8s/tp-root-ca.crt -o /dev/null -w "HTTPS https://$H:$P/login.php -> %{http_code} (certificat vérifié : %{ssl_verify_result} = 0 si OK)\n" "https://$H:$P/login.php"

echo; echo "=== 5. Sans la CA du TP, le client refuse (CA inconnue)"
curl -s $R -o /dev/null "https://$H:$P/login.php" || echo "refusé : code curl $? (60 = certificat non vérifiable)"

echo; echo "=== 6. HTTP redirigé vers HTTPS"
curl -s --resolve $H:9080:127.0.0.1 -o /dev/null -w "http://$H:9080/ -> %{http_code} %{redirect_url}\n" "http://$H:9080/login.php"

echo; echo "=== 7. Prochain renouvellement automatique"
kubectl -n rbac-tp get certificate rbac-tls -o jsonpath='Expire : {.status.notAfter}{"\n"}Renouvellement prévu : {.status.renewalTime}{"\n"}'
