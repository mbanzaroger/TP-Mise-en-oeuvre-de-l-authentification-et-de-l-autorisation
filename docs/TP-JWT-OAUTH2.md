# TP – Sécurisation d'une API avec JWT et OAuth2 / OpenID Connect

Objectifs :
1. Manipuler des JWT
2. Comprendre un flux OAuth2 / OIDC
3. Sécuriser une API

---

## Ce qui a été ajouté à l'application

| Rôle | Fichiers | Description |
|---|---|---|
| **Serveur d'autorisation** (fournisseur d'identité) | `public/oidc/` | Découverte, JWKS, autorisation + consentement, jetons, UserInfo |
| **API protégée** (serveur de ressources) | `public/api/` | Vérifie le JWT, les scopes OAuth2 et les droits RBAC |
| **Application cliente** | `public/client/` | « Portail RBAC » : déroule le flux et affiche chaque étape |
| **Outil JWT** | `public/jwt.php` | Décoder, vérifier, rejouer les attaques |
| Bibliothèque | `inc/oauth.php` | JWT RS256 écrit sans dépendance, pour voir chaque contrôle |
| Base de données | `sql/migration_002_oauth.sql` | Clients, codes d'autorisation, clés de signature |

### Points d'accès

| Adresse | Rôle |
|---|---|
| `/.well-known/openid-configuration` | Découverte OIDC : liste des adresses et capacités |
| `/oidc/jwks.php` | Clés **publiques** pour vérifier les signatures |
| `/oidc/authorize.php` | Connexion + consentement, renvoie un **code** |
| `/oidc/token.php` | Échange code → jetons ; Client Credentials |
| `/oidc/userinfo.php` | Profil de l'utilisateur (scope `openid`) |
| `GET /api/me.php` | Tout jeton valide |
| `GET /api/resources.php` | Scope `api.read` ; droits RBAC de l'utilisateur |
| `GET /api/users.php` | Scope `api.admin` **et** droit RBAC « administrer » |
| `POST /api/paiement.php` | Scope `paiement.write` (service à service) |

### Clients enregistrés

| client_id | Secret | Flux | Scopes possibles |
|---|---|---|---|
| `portail-rbac` | `portail-secret` | Authorization Code + PKCE | openid profile email roles api.read api.admin |
| `service-commandes` | `commandes-secret` | Client Credentials | api.read paiement.write |

---

## 1. Mettre à jour le Codespace

**Docker Compose (ports 8443 / 8080)**
```bash
git pull
docker compose exec -T db mariadb -uroot -proot < sql/migration_002_oauth.sql   # ajoute les tables OAuth2
docker compose up -d --build
```

**Kubernetes (port 9443)** — facultatif
```bash
docker build -t rbac-app:tp . && k3d image import rbac-app:tp -c tp-certs
kubectl -n rbac-tp exec -i deploy/mariadb -- mariadb -uroot -proot < sql/migration_002_oauth.sql
kubectl -n rbac-tp rollout restart deploy/rbac-app
```

## 2. Comprendre le flux OAuth2 / OIDC (dans le navigateur)

Menu **OAuth2 / OIDC** → cocher les scopes → **Se connecter**.

```
Navigateur        Portail (client)        Serveur d'autorisation          API
    │  Se connecter   │                           │                         │
    │────────────────►│ state, nonce, PKCE        │                         │
    │◄─ redirection ──│ (code_verifier gardé)     │                         │
    │──── /oidc/authorize.php?client_id&scope&state&nonce&code_challenge ──►│
    │◄──────────── connexion + consentement ──────│                         │
    │──── /client/callback.php?code&state&iss ───►│                         │
    │                 │── POST /oidc/token.php ──►│ vérifie secret, code,   │
    │                 │   code + secret + verifier│ redirect_uri, PKCE      │
    │                 │◄── access_token + id_token│                         │
    │                 │── Authorization: Bearer access_token ──────────────►│ vérifie le JWT,
    │                 │◄─────────────────────────────────────── 200 / 401 / 403 scopes, RBAC
```

La page de retour affiche chaque étape : la demande, le code, l'échange, les deux jetons décodés,
le **rejeu du code refusé**, la vérification du **nonce**, et les appels à l'API.

À tester :
- **amartin** avec `api.admin` → `/api/users.php` : **200**
- **cpetit** avec `api.admin` → `/api/users.php` : **403** — l'application a le scope, mais l'utilisateur n'a pas le rôle
- **Refuser** le consentement → `access_denied`
- l'**id_token** envoyé à l'API → **401** : audience incorrecte

## 3. Manipuler des JWT

Menu **Outil JWT** (pré-rempli avec le dernier jeton obtenu) :

| Action | Résultat de l'API | Pourquoi |
|---|---|---|
| Décoder et vérifier | 200 | Signature RS256, `iss`, `exp`, `aud` valides |
| Modifier la charge utile sans re-signer | 401 | La signature ne correspond plus |
| `alg: none` | 401 | Le serveur impose RS256, il ne lit pas l'algorithme dans le jeton |
| Confusion RS256 → HS256 | 401 | Même raison : sinon la clé publique servirait de secret HMAC |
| Jeton expiré | 401 | `exp` dépassé |

À retenir : un JWT est **encodé** (base64url), pas **chiffré**. Tout le monde peut lire son contenu ;
la signature empêche seulement de le **modifier**. Ne jamais y mettre de secret.

## 4. En ligne de commande

```bash
bash scripts/oauth-demo.sh                          # Docker : https://localhost:8443
bash scripts/oauth-demo.sh https://localhost:9443   # Kubernetes
```
Découverte, JWKS, Client Credentials, décodage du jeton, appels à l'API (200 / 403 / 201) et 5 attaques refusées (401).

---

## Notions à retenir

**JWT** = `base64url(en-tête).base64url(revendications).base64url(signature)`

| Revendication | Sens | Contrôle de l'API |
|---|---|---|
| `iss` | Émetteur | doit être notre serveur d'autorisation |
| `sub` | Sujet (utilisateur ou service) | identité utilisée pour le RBAC |
| `aud` | Destinataire | doit être `rbac-api` |
| `exp` / `nbf` / `iat` | Validité | 10 minutes, tolérance de 30 s |
| `scope` | Ce que l'**application** peut faire | vérifié par point d'accès |
| `roles` | Rôles de l'**utilisateur** | informatif ; l'API relit les droits en base |
| `nonce` (id_token) | Anti-rejeu | comparé par le client |

| | OAuth2 | OpenID Connect |
|---|---|---|
| Sert à | **Autoriser** une application à appeler une API | **Authentifier** l'utilisateur (couche au-dessus d'OAuth2) |
| Jeton | `access_token`, pour l'API | `id_token`, pour le client |
| Scope clé | `api.read`, `api.admin`… | `openid` (+ profile, email) |

**Flux** :
- *Authorization Code + PKCE* : un utilisateur dans une application. PKCE empêche qu'un code volé soit échangé.
- *Client Credentials* : service à service, sans utilisateur.
- *Implicit* et *Password* : obsolètes, à ne plus utiliser.

**Protections mises en œuvre** : adresse de retour enregistrée (pas de redirection ouverte), `state` (CSRF),
`nonce`, PKCE S256 obligatoire, code à usage unique de 60 s stocké sous forme d'empreinte, secret client haché,
`iss` dans la réponse (RFC 9207), algorithme imposé par le serveur, audience vérifiée, jetons courts,
401 / 403 avec `WWW-Authenticate`, journal d'audit de chaque émission et de chaque refus.

**Simplifications du TP** : client et serveur d'autorisation sur le même site, pas de jeton de rafraîchissement,
pas de révocation. En production : un fournisseur d'identité éprouvé (Keycloak, Microsoft Entra ID, Auth0…)
et une bibliothèque JWT reconnue.

## Questions pour le compte rendu

1. Quelle différence entre `access_token` et `id_token` ? Pourquoi l'API refuse-t-elle l'id_token ?
2. À quoi servent `state`, `nonce` et PKCE ? Quelle attaque chacun empêche-t-il ?
3. Pourquoi l'API refuse-t-elle un jeton dont on a seulement modifié le scope ?
4. Pourquoi cpetit reçoit-il 403 sur `/api/users.php` alors que son jeton contient `api.admin` ?
5. Pourquoi un JWT ne doit-il pas contenir de mot de passe ou de donnée secrète ?
6. Quand utiliser Authorization Code + PKCE, et quand Client Credentials ?
