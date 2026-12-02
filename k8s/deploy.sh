#!/usr/bin/env bash
# =====================================================================
#  TP – Gestion automatisée des certificats
#  1. crée un cluster Kubernetes local (k3d = k3s dans Docker, avec Traefik)
#  2. déploie cert-manager
#  3. crée une PKI interne (CA racine + émetteur) et obtient un certificat
#  4. déploie l'application et la sécurise en HTTPS
#
#  Usage : bash k8s/deploy.sh          (depuis la racine du dépôt)
# =====================================================================
set -euo pipefail
cd "$(dirname "$0")/.."

CLUSTER=tp-certs
CM_FALLBACK=v1.21.3
say() { printf '\n\033[1;34m==> %s\033[0m\n' "$*"; }

# --- 0. Outils ----------------------------------------------------------
command -v docker >/dev/null || { echo "Docker est requis."; exit 1; }
if ! command -v kubectl >/dev/null; then
  say "Installation de kubectl"
  curl -sLo /tmp/kubectl "https://dl.k8s.io/release/$(curl -sL https://dl.k8s.io/release/stable.txt)/bin/linux/amd64/kubectl"
  sudo install -m 0755 /tmp/kubectl /usr/local/bin/kubectl
fi
if ! command -v k3d >/dev/null; then
  say "Installation de k3d"
  curl -s https://raw.githubusercontent.com/k3d-io/k3d/main/install.sh | bash
fi

# --- 1. Cluster ---------------------------------------------------------
if ! k3d cluster list 2>/dev/null | grep -q "^$CLUSTER "; then
  say "Création du cluster $CLUSTER (HTTP 9080, HTTPS 9443)"
  k3d cluster create "$CLUSTER" -p "9080:80@loadbalancer" -p "9443:443@loadbalancer" --wait
fi
kubectl config use-context "k3d-$CLUSTER" >/dev/null

# --- 2. cert-manager ----------------------------------------------------
CM=$(curl -s https://api.github.com/repos/cert-manager/cert-manager/releases/latest | grep -m1 '"tag_name"' | cut -d'"' -f4 || true)
CM=${CM:-$CM_FALLBACK}
say "Déploiement de cert-manager $CM"
kubectl apply -f "https://github.com/cert-manager/cert-manager/releases/download/$CM/cert-manager.yaml" >/dev/null
for d in cert-manager cert-manager-cainjector cert-manager-webhook; do
  kubectl -n cert-manager rollout status deploy/$d --timeout=180s
done
# Le webhook doit répondre avant de créer des ressources cert-manager
for i in $(seq 1 30); do
  kubectl apply --dry-run=server -f k8s/10-issuers.yaml >/dev/null 2>&1 && break
  sleep 3
done

# --- 3. Image de l'application -----------------------------------------
say "Construction de l'image de l'application"
# Si le cache de construction de Docker est abîmé ("parent snapshot ... not found"),
# on le vide et on réessaie, puis on tente l'ancien moteur de construction.
if ! docker build -t rbac-app:tp .; then
  echo "Échec de construction : nettoyage du cache Docker et nouvel essai..."
  docker builder prune -af >/dev/null 2>&1 || true
  if ! docker build --no-cache -t rbac-app:tp .; then
    echo "Nouvel essai avec l'ancien moteur de construction..."
    DOCKER_BUILDKIT=0 docker build --no-cache -t rbac-app:tp .
  fi
fi
k3d image import rbac-app:tp -c "$CLUSTER"

# --- 4. PKI et certificat ----------------------------------------------
say "Création de la PKI interne et demande du certificat"
kubectl apply -f k8s/00-namespace.yaml
kubectl apply -f k8s/10-issuers.yaml
kubectl -n cert-manager wait certificate/tp-root-ca --for=condition=Ready --timeout=90s
kubectl wait clusterissuer/tp-ca --for=condition=Ready --timeout=60s
kubectl apply -f k8s/20-certificate.yaml
kubectl -n rbac-tp wait certificate/rbac-tls --for=condition=Ready --timeout=90s

# --- 5. Base de données et application ---------------------------------
say "Déploiement de la base et de l'application"
kubectl -n rbac-tp create configmap db-schema --from-file=schema.sql=sql/schema.sql \
  --dry-run=client -o yaml | kubectl apply -f -
kubectl apply -f k8s/30-database.yaml -f k8s/40-app.yaml -f k8s/50-ingress.yaml
kubectl -n rbac-tp rollout status deploy/mariadb --timeout=180s
kubectl -n rbac-tp rollout status deploy/rbac-app --timeout=180s

# --- 6. CA racine exportée pour que le client puisse faire confiance ---
kubectl -n cert-manager get secret tp-root-ca -o jsonpath='{.data.ca\.crt}' | base64 -d > k8s/tp-root-ca.crt

say "Terminé"
kubectl -n rbac-tp get certificate,certificaterequest,secret/rbac-tls,ingress
cat <<TXT

Accès HTTPS :
  - dans le Codespace : bash k8s/verify.sh
  - navigateur (Codespaces) : onglet Ports -> 9443 -> protocole HTTPS -> 🌐
  - sur votre PC : https://rbac.localhost:9443
    (faire confiance à k8s/tp-root-ca.crt pour supprimer l'avertissement)
TXT
