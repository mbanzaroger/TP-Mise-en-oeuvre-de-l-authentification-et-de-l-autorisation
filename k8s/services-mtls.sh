#!/usr/bin/env bash
# =====================================================================
#  TP – Deux services, certificats client / serveur, communication sécurisée
#  Déploie service-commandes (client) et api-paiement (serveur) en mTLS,
#  puis vérifie la communication et les refus.
#  Prérequis : bash k8s/deploy.sh   (cluster + cert-manager)
# =====================================================================
set -uo pipefail
cd "$(dirname "$0")/.."
NS=tp-services
say() { printf '\n\033[1;34m==> %s\033[0m\n' "$*"; }
kubectl get clusterissuer selfsigned >/dev/null 2>&1 || { echo "Lancez d'abord : bash k8s/deploy.sh"; exit 1; }

say "Déploiement des deux services"
kubectl apply -f k8s/70-services-mtls.yaml
for c in services-ca api-paiement-tls service-commandes-tls service-inconnu-tls; do
  kubectl -n $NS wait certificate/$c --for=condition=Ready --timeout=90s
done

# Intrus : certificat portant le NOM de service-commandes, mais signé par une CA pirate
T=$(mktemp -d)
openssl req -x509 -nodes -newkey ec -pkeyopt ec_paramgen_curve:P-256 -days 1 -keyout $T/ca.key -out $T/ca.crt \
  -subj "/CN=CA pirate" -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign" 2>/dev/null
openssl req -nodes -newkey ec -pkeyopt ec_paramgen_curve:P-256 -keyout $T/tls.key -out $T/tls.csr \
  -subj "/O=CESI - TP/OU=services/CN=service-commandes" 2>/dev/null
printf "extendedKeyUsage=clientAuth\n" > $T/ext
openssl x509 -req -in $T/tls.csr -CA $T/ca.crt -CAkey $T/ca.key -CAcreateserial -days 1 -out $T/tls.crt -extfile $T/ext 2>/dev/null
kubectl -n $NS create secret generic intrus-tls --from-file=tls.crt=$T/tls.crt --from-file=tls.key=$T/tls.key \
  --dry-run=client -o yaml | kubectl apply -f - >/dev/null
rm -rf $T
kubectl -n $NS rollout restart deploy/testeur >/dev/null
for d in api-paiement service-commandes testeur; do kubectl -n $NS rollout status deploy/$d --timeout=180s; done
sleep 12   # laisse service-commandes faire au moins un appel

TEST() { kubectl -n $NS exec deploy/testeur -- sh -c "$1" 2>&1; }
API=https://api-paiement.tp-services.svc:8443/paiement
CA=/certs/inconnu/ca.crt     # CA des services, pour vérifier le serveur

say "1. Certificats émis par cert-manager"
kubectl -n $NS get certificate
for s in api-paiement-tls service-commandes-tls; do
  echo "--- $s"
  kubectl -n $NS get secret $s -o jsonpath='{.data.tls\.crt}' | base64 -d \
    | openssl x509 -noout -subject -issuer -enddate -ext extendedKeyUsage 2>/dev/null | sed 's/^/    /'
done

say "2. Communication sécurisée : service-commandes -> api-paiement"
kubectl -n $NS logs deploy/service-commandes --tail=2

say "3. Le serveur authentifie et autorise le client"
printf '%-46s' "a) pod sans certificat client";     TEST "curl -s --cacert $CA -w ' [HTTP %{http_code}]' $API"; echo
printf '%-46s' "b) intrus : même nom, CA pirate";   TEST "curl -s --cacert $CA --cert /certs/intrus/tls.crt --key /certs/intrus/tls.key -w ' [HTTP %{http_code}]' $API"; echo
printf '%-46s' "c) service-inconnu : bonne CA";      TEST "curl -s --cacert $CA --cert /certs/inconnu/tls.crt --key /certs/inconnu/tls.key -w ' [HTTP %{http_code}]' $API"; echo

say "4. Le client authentifie le serveur"
IP=$(kubectl -n $NS get pod -l app=api-paiement -o jsonpath='{.items[0].status.podIP}')
printf '%-46s' "a) appel par IP ($IP), nom absent du certificat"
kubectl -n $NS exec deploy/service-commandes -- sh -c "curl -s --cacert /tls/ca.crt --cert /tls/tls.crt --key /tls/tls.key https://$IP:8443/ -o /dev/null; echo \"curl=\$? (60 = serveur refusé)\""
printf '%-46s' "b) client sans la CA des services"
kubectl -n $NS exec deploy/service-commandes -- sh -c "curl -s --cert /tls/tls.crt --key /tls/tls.key $API -o /dev/null; echo \"curl=\$? (60 = serveur refusé)\""

say "5. Aucune communication en clair"
printf '%-46s' "HTTP non chiffré vers api-paiement"
TEST "curl -s -o /dev/null -w 'HTTP %{http_code} (400 = refusé, TLS obligatoire)' http://api-paiement.tp-services.svc:8443/paiement"; echo

say "Résumé"
cat <<TXT
  service-commandes  ── mTLS ──►  api-paiement   : 200 (authentifié ET autorisé)
  sans certificat                               : 401
  CA pirate (même nom)                          : 401 (usurpation impossible)
  service-inconnu (bonne CA)                    : 403 (authentifié, non autorisé)
  serveur mal nommé / CA inconnue               : refusé par le client
  HTTP en clair                                 : 400

Suivre les appels en direct :  kubectl -n $NS logs -f deploy/service-commandes
TXT
