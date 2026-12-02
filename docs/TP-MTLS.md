# TP – Mise en œuvre du mTLS

Objectifs :
1. Mettre en place mTLS
2. Vérifier l'authentification bidirectionnelle

Prérequis : le cluster du TP cert-manager (`bash k8s/deploy.sh`).

---

## TLS ou mTLS ?

| | TLS (HTTPS classique) | mTLS (TLS mutuel) |
|---|---|---|
| Le serveur présente un certificat | oui | oui |
| Le client vérifie le serveur | oui | oui |
| Le client présente un certificat | non | **oui** |
| Le serveur vérifie le client | non | **oui** |
| Usage typique | sites web publics | API entre services, accès d'administration, IoT, zéro confiance |

```
Client (curl)                                    Traefik (mtls.localhost)
   │ ── ClientHello (SNI mtls.localhost) ───────────────► │
   │ ◄── certificat serveur (TP RBAC Root CA)             │
   │ ◄── CertificateRequest : « CA acceptées : TP Client CA »
   │ vérifie le serveur avec tp-root-ca.crt               │
   │ ── certificat client amartin + preuve de clé ──────► │ vérifie : CA, dates, usage « client auth »
   │ ◄══════════ canal chiffré, deux identités prouvées ══►│
   │ ── GET /mtls.php ──────────────────────────────────► │ ── + identité du client ──► application PHP
```

## Ce qui est déployé (`k8s/60-mtls.yaml`)

| Ressource | Rôle |
|---|---|
| Certificate `client-ca` + Issuer `client-ca-issuer` | CA **dédiée aux clients**, séparée de la CA des serveurs |
| Certificate `client-amartin` | Certificat client : CN=amartin, OU=Administrateurs, usage **client auth** uniquement, 30 jours |
| Certificate `client-mauvais-usage` | Contre-exemple : bonne CA mais usage **server auth** |
| TLSOption `mtls` | Traefik **exige et vérifie** le certificat client (`RequireAndVerifyClientCert`), TLS 1.2 minimum, SNI strict |
| Middleware `client-cert-info` | Transmet l'identité vérifiée à l'application |
| Middleware `strip-client-cert` | Sur l'entrée normale, supprime tout en-tête d'identité forgé par un client |
| Ingress `rbac-mtls` | `https://mtls.localhost:9443` : mTLS obligatoire |
| Page `public/mtls.php` | Affiche l'identité du client reçue de Traefik |

Le site principal (`rbac.localhost`) reste en TLS simple : seule l'entrée `mtls.localhost` exige un certificat client.

---

## 1. Mettre en place et vérifier

```bash
git pull
bash k8s/mtls.sh
```

Résultat attendu :

| Test | Résultat |
|---|---|
| Le serveur s'authentifie | `issuer=… TP RBAC Root CA`, `Verify return code: 0 (ok)` |
| CA exigée par le serveur | `TP Client CA` |
| a) sans certificat client | ❌ refusé pendant la poignée de main TLS |
| b) certificat amartin | ✅ accepté, l'application reçoit `CN=amartin` |
| c) certificat d'une autre CA | ❌ refusé |
| d) bonne CA, usage serveur | ❌ refusé |
| En-tête d'identité forgé sur l'entrée normale | supprimé : « PAS DE mTLS » |
| Site principal sans certificat client | 200 |

## 2. À la main

```bash
R="--resolve mtls.localhost:9443:127.0.0.1 --cacert k8s/tp-root-ca.crt"
curl $R https://mtls.localhost:9443/mtls.php                                   # refusé
curl $R --cert k8s/clients/amartin.crt --key k8s/clients/amartin.key https://mtls.localhost:9443/mtls.php
```
Voir la demande de certificat client envoyée par le serveur :
```bash
echo | openssl s_client -connect 127.0.0.1:9443 -servername mtls.localhost 2>/dev/null | grep -A1 "Acceptable client certificate CA names"
```
Observer la poignée de main complète (les deux certificats échangés) :
```bash
openssl s_client -connect 127.0.0.1:9443 -servername mtls.localhost -CAfile k8s/tp-root-ca.crt \
  -cert k8s/clients/amartin.crt -key k8s/clients/amartin.key -state </dev/null 2>&1 | grep -E "SSL_connect|Verify return"
```
Lire le certificat client :
```bash
openssl x509 -in k8s/clients/amartin.crt -noout -subject -issuer -dates -ext extendedKeyUsage
kubectl -n rbac-tp get certificate
```

## Et le navigateur ?

Dans Codespaces, le proxy de GitHub termine la connexion TLS du navigateur : il ne peut pas transmettre
un certificat client jusqu'à Traefik. Le mTLS se teste donc avec `curl` / `openssl` dans le terminal.
Sur un PC avec Docker et k3d, on peut importer `k8s/clients/amartin.p12` (mot de passe `tp-mtls`)
dans le navigateur, puis ouvrir `https://mtls.localhost:9443/mtls.php` : le navigateur demande quel certificat présenter.

---

## Notions à retenir

- **Authentification bidirectionnelle** : les deux parties prouvent qu'elles possèdent la clé privée de leur certificat
  pendant la poignée de main, avant tout échange HTTP. Sans certificat valide, la page n'est jamais atteinte.
- **CA séparées** : une CA pour les serveurs, une pour les clients. Le serveur ne fait confiance qu'à la CA clients :
  un certificat serveur valide ne permet pas de se connecter comme client.
- **Usage (Extended Key Usage)** : `client auth` pour un client, `server auth` pour un serveur. Un certificat est refusé hors de son usage.
- **Identité transmise à l'application** : Traefik vérifie, puis transmet le sujet du certificat. L'application peut s'en servir
  pour l'autorisation (ex. OU=Administrateurs). Il faut empêcher un client de forger cet en-tête sur les autres entrées.
- **Cycle de vie** : cert-manager renouvelle aussi les certificats clients (30 jours, renouvelés 10 jours avant).
  Pour retirer un accès avant l'expiration : supprimer le certificat, ou révoquer (CRL / OCSP), ou des durées très courtes.

## Questions pour le compte rendu

1. À quel moment de la connexion le serveur refuse-t-il un client sans certificat ? Quel code d'erreur `curl` obtient-on ?
2. Pourquoi utiliser une CA clients distincte de la CA serveurs ?
3. Pourquoi le certificat `client-mauvais-usage`, signé par la bonne CA, est-il refusé ?
4. Comment l'application connaît-elle l'identité du client ? Quel risque si l'en-tête n'était pas supprimé sur les autres entrées ?
5. Citez deux cas d'usage réels du mTLS.
