# TP – Gestion automatisée des certificats (cert-manager)

Objectifs :
1. Déployer cert-manager
2. Obtenir un certificat
3. Sécuriser un accès HTTPS

---

## Architecture

```
Navigateur / curl
      │ HTTPS :9443   (HTTP :9080 → redirigé vers HTTPS)
      ▼
┌──────────────── Cluster k3d « tp-certs » ────────────────┐
│  Traefik (Ingress)  ◄── secret rbac-tls (tls.crt/tls.key) │
│      │ HTTP interne                    ▲                  │
│      ▼                                 │ crée / renouvelle│
│  rbac-app (PHP) ──► db (MariaDB)   cert-manager           │
│                                        │                  │
│        ClusterIssuer selfsigned ──► Certificate tp-root-ca│
│        ClusterIssuer tp-ca (CA)  ──► Certificate rbac-tls │
└───────────────────────────────────────────────────────────┘
```

| Fichier | Contenu |
|---|---|
| `k8s/10-issuers.yaml` | Émetteur auto-signé, CA racine du TP, émetteur `tp-ca` |
| `k8s/20-certificate.yaml` | Certificat du site (2 h, renouvelé 1 h avant expiration) |
| `k8s/30-database.yaml` | MariaDB, volume persistant, secret du mot de passe |
| `k8s/40-app.yaml` | Application PHP |
| `k8s/50-ingress.yaml` | Traefik : entrée HTTPS avec `rbac-tls`, redirection HTTP → HTTPS |
| `k8s/letsencrypt-example.yaml` | Exemple d'émetteur public Let's Encrypt (non appliqué) |

Pourquoi une CA interne et pas Let's Encrypt ? Let's Encrypt doit joindre le site depuis Internet
avec un vrai nom de domaine (défi HTTP-01 ou DNS-01). Ce n'est pas possible depuis Codespaces
ou un poste local. Le principe de cert-manager reste identique : seul l'émetteur change.

---

## 1. Déployer (une seule commande)

Depuis la racine du dépôt, dans le Codespace :
```bash
bash k8s/deploy.sh
```
Le script installe k3d et kubectl si besoin, crée le cluster, déploie cert-manager,
la PKI, le certificat, la base, l'application et l'Ingress. Comptez 3 à 5 minutes.

## 2. Observer cert-manager

```bash
kubectl -n cert-manager get pods                       # contrôleur, cainjector, webhook
kubectl get clusterissuer                              # selfsigned, tp-ca : READY True
kubectl -n rbac-tp get certificate                     # rbac-tls : READY True
kubectl -n rbac-tp describe certificate rbac-tls       # événements : Issuing → Issued
kubectl -n rbac-tp get certificaterequest              # la demande signée par tp-ca
kubectl -n rbac-tp get secret rbac-tls -o jsonpath='{.data.tls\.crt}' | base64 -d | openssl x509 -noout -text | head -20
```

## 3. Vérifier l'accès HTTPS

```bash
bash k8s/verify.sh
```
Le script montre : le certificat présenté par Traefik, la version TLS, la vérification
de la chaîne **sans `-k`** grâce à la CA du TP, le refus sans cette CA, la redirection HTTP → HTTPS,
et la date du prochain renouvellement.

Navigateur dans Codespaces : onglet *Ports* → **9443** → *Modifier le protocole du port* → **HTTPS** → 🌐.

## 4. Démontrer le renouvellement automatique

```bash
bash k8s/renew-demo.sh                                 # renouvellement forcé : le n° de série change
kubectl -n rbac-tp get certificate rbac-tls -w         # renouvellement automatique (environ toutes les heures)
```

## 5. Nettoyer

```bash
bash k8s/destroy.sh
```

---

## Notions à retenir

| Ressource | Rôle |
|---|---|
| **Issuer / ClusterIssuer** | Qui signe : auto-signé, CA interne, ACME (Let's Encrypt), Vault… Un Issuer sert un namespace, un ClusterIssuer tout le cluster. |
| **Certificate** | Ce que l'on veut : domaines, durée, algorithme, secret de destination. |
| **CertificateRequest** | La demande (CSR) créée par cert-manager et signée par l'émetteur. |
| **Secret TLS** | Le résultat : `tls.crt`, `tls.key`, `ca.crt`, utilisé par l'Ingress. |

- **Automatisation** : cert-manager surveille chaque Certificate et le renouvelle avant `renewBefore`,
  sans intervention ni coupure. C'est indispensable avec des certificats publics de plus en plus courts
  (200 jours maximum depuis mars 2026, 47 jours en 2029).
- **Rotation de clé** : `rotationPolicy: Always` génère une nouvelle clé privée à chaque renouvellement.
- **Terminaison TLS** : Traefik déchiffre puis transmet en HTTP dans le cluster avec `X-Forwarded-Proto: https`.
  L'application le détecte (cookie `Secure`, HSTS).
- **Chaîne de confiance** : `rbac-tls` ← `TP RBAC Root CA`. Un client fait confiance au site
  dès qu'il fait confiance à la racine (`k8s/tp-root-ca.crt`).

## Questions pour le compte rendu

1. Quelle différence entre un Issuer et un ClusterIssuer ?
2. Quelles étapes cert-manager enchaîne-t-il entre la création du Certificate et le secret `rbac-tls` ?
   (indice : `kubectl describe certificate rbac-tls`)
3. Pourquoi `curl` refuse-t-il la connexion sans `--cacert k8s/tp-root-ca.crt` ?
4. Que se passe-t-il quand on supprime le secret `rbac-tls` ? Le site est-il coupé ?
5. Qu'est-ce qui changerait pour obtenir un certificat Let's Encrypt en production ?
