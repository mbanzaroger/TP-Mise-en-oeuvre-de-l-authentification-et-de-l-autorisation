#!/usr/bin/env bash
# =====================================================================
#  TP – Mise en œuvre du mTLS
#  1. déploie la CA clients, les certificats clients et l'option mTLS de Traefik
#  2. vérifie l'authentification bidirectionnelle (5 cas)
#  Prérequis : bash k8s/deploy.sh   (cluster + cert-manager + application)
# =====================================================================
set -uo pipefail
cd "$(dirname "$0")/.."
say() { printf '\n\033[1;34m==> %s\033[0m\n' "$*"; }
kubectl get namespace rbac-tp >/dev/null 2>&1 || { echo "Lancez d'abord : bash k8s/deploy.sh"; exit 1; }

say "Déploiement du mTLS"
kubectl apply -f k8s/20-certificate.yaml -f k8s/50-ingress.yaml -f k8s/60-mtls.yaml
for c in client-ca client-amartin client-mauvais-usage rbac-tls; do
  kubectl -n rbac-tp wait certificate/$c --for=condition=Ready --timeout=90s
done
# Le certificat serveur doit couvrir mtls.localhost (réémis par cert-manager)
for i in $(seq 1 20); do
  kubectl -n rbac-tp get secret rbac-tls -o jsonpath='{.data.tls\.crt}' | base64 -d \
    | openssl x509 -noout -ext subjectAltName 2>/dev/null | grep -q mtls.localhost && break
  sleep 3
done
kubectl -n rbac-tp rollout restart deploy/rbac-app >/dev/null   # charge mtls.php
kubectl -n rbac-tp rollout status deploy/rbac-app --timeout=120s >/dev/null
sleep 5   # Traefik recharge le certificat et l'option TLS

say "Export des certificats clients dans k8s/clients/"
D=k8s/clients; mkdir -p $D; chmod 700 $D
get() { kubectl -n rbac-tp get secret "$1" -o jsonpath="{.data.${2//./\\.}}" | base64 -d; }
get client-amartin tls.crt > $D/amartin.crt; get client-amartin tls.key > $D/amartin.key
get client-mauvais-usage tls.crt > $D/mauvais-usage.crt; get client-mauvais-usage tls.key > $D/mauvais-usage.key
get client-ca ca.crt > $D/client-ca.crt
kubectl -n cert-manager get secret tp-root-ca -o jsonpath='{.data.ca\.crt}' | base64 -d > k8s/tp-root-ca.crt
# Certificat d'un intrus : signé par une CA que le serveur ne connaît pas
openssl req -x509 -nodes -newkey ec -pkeyopt ec_paramgen_curve:P-256 -days 1 \
  -keyout $D/intrus.key -out $D/intrus.crt -subj "/CN=intrus" -addext "extendedKeyUsage=clientAuth" 2>/dev/null
chmod 600 $D/*.key
# Pour un navigateur sur votre PC : fichier .p12 (mot de passe : tp-mtls)
openssl pkcs12 -export -in $D/amartin.crt -inkey $D/amartin.key -certfile $D/client-ca.crt \
  -name "amartin (TP mTLS)" -out $D/amartin.p12 -passout pass:tp-mtls 2>/dev/null

R="--resolve mtls.localhost:9443:127.0.0.1 --cacert k8s/tp-root-ca.crt"
U=https://mtls.localhost:9443/mtls.php
t() { local label=$1; shift
  code=$(curl -s $R "$@" -o /tmp/mtls.html -w "%{http_code}" $U); rc=$?
  if [ "$code" = 200 ]; then res="✅ ACCEPTÉ (HTTP 200)"; else res="❌ REFUSÉ pendant la poignée de main TLS (curl $rc)"; fi
  printf "%-52s %s\n" "$label" "$res"; }

say "1. Le serveur s'authentifie auprès du client"
echo | openssl s_client -connect 127.0.0.1:9443 -servername mtls.localhost -CAfile k8s/tp-root-ca.crt 2>/dev/null \
  | grep -E "^ *(subject|issuer)=|Verify return code" | head -3

say "2. Le serveur exige un certificat client, signé par :"
echo | openssl s_client -connect 127.0.0.1:9443 -servername mtls.localhost 2>/dev/null \
  | sed -n '/Acceptable client certificate CA names/{n;p}'

say "3. Le client s'authentifie auprès du serveur"
t "a) sans certificat client"
t "b) certificat amartin (CA clients, usage client)" --cert $D/amartin.crt --key $D/amartin.key
grep -q "mTLS RÉUSSI" /tmp/mtls.html && echo "   -> l'application a reçu l'identité : CN=$(grep -oE '<td><b>[^<]*' /tmp/mtls.html | head -1 | sed 's/<td><b>//')"
t "c) certificat d'une autre CA (intrus)" --cert $D/intrus.crt --key $D/intrus.key
t "d) bonne CA mais usage « serveur »" --cert $D/mauvais-usage.crt --key $D/mauvais-usage.key

say "4. Un client ne peut pas forger son identité sur l'entrée normale"
curl -s --resolve rbac.localhost:9443:127.0.0.1 --cacert k8s/tp-root-ca.crt \
  -H 'X-Forwarded-Tls-Client-Cert-Info: Subject%3D%22CN%3Dpirate%22' https://rbac.localhost:9443/mtls.php \
  | grep -q "PAS DE mTLS" && echo "✅ en-tête forgé supprimé par Traefik : « PAS DE mTLS »"

say "5. Le site principal reste accessible sans certificat client"
curl -s --resolve rbac.localhost:9443:127.0.0.1 --cacert k8s/tp-root-ca.crt -o /dev/null -w "https://rbac.localhost:9443/login.php -> %{http_code}\n" https://rbac.localhost:9443/login.php

cat <<TXT

Fichiers clients : $D/  (amartin.crt/.key, amartin.p12 mot de passe « tp-mtls »)
Commande à la main :
  curl $R --cert $D/amartin.crt --key $D/amartin.key $U
TXT
