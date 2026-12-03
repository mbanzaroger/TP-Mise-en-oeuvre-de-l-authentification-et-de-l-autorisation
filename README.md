# TP – Contrôle d'accès par rôles (RBAC) en PHP / MySQL

Application web qui répond aux 4 objectifs du TP :

| Objectif | Page | Ce qu'on y fait |
|---|---|---|
| Créer des utilisateurs | `users.php` | Création (mot de passe haché), activation/désactivation, suppression, changement de mot de passe |
| Définir des rôles | `roles.php` | Création de rôles, matrice utilisateurs × rôles |
| Restreindre l'accès aux ressources | `resources.php` | Matrice rôles × actions (lire, écrire, supprimer, administrer) par ressource, verrouillage |
| Vérifier les permissions | `check.php`, `resource.php`, `audit.php` | Test d'un accès, permissions effectives, accès réel avec erreur 403, journal |

## Structure

```
rbac-tp/
├── inc/bootstrap.php   # BDD, session, auth, moteur de décision RBAC, CSRF, mise en page
├── sql/schema.sql      # Tables + données d'exemple
├── public/             # Racine web
│   ├── login.php / logout.php
│   ├── index.php       # "Mon espace" : mes droits sur chaque ressource
│   ├── resource.php    # Ouverture réelle d'une ressource (contrôle serveur, 403)
│   ├── users.php  roles.php  resources.php  check.php  audit.php
│   └── style.css
├── Dockerfile / docker-compose.yml
```

## Modèle de données

```
users ──< user_roles >── roles ──< permissions >── resources
                                    (action)
audit_log : trace de chaque décision (autorisé / refusé + motif)
```

## Installation

### Option A – XAMPP / WAMP / MAMP
1. Copier le dossier `rbac-tp` dans `htdocs` (ou `www`).
2. phpMyAdmin → onglet SQL → exécuter `sql/schema.sql`.
3. Dans `inc/bootstrap.php`, mettre vos identifiants MySQL (sous XAMPP : `DB_USER = 'root'`, `DB_PASS = ''`).
4. Ouvrir `http://localhost/rbac-tp/public/login.php`.

### Option B – Docker
```bash
docker compose up --build
```
Puis `https://localhost:8443` (site en HTTPS ; `http://localhost:8080` y redirige) et `http://localhost:8081` (Adminer, pour voir la base).

**Voir la base avec Adminer** (port 8081) : Système `MySQL`, Serveur `db`, Utilisateur `root`, Mot de passe `root`, Base `rbac_tp`.
Après avoir créé un utilisateur dans le site, ouvrez la table `users` puis `user_roles` : il y apparaît.

**Voir la base en ligne de commande** :
```bash
docker compose exec db mariadb -uroot -proot rbac_tp -e "SELECT id, login, full_name, active, created_at FROM users;"
```

**Repartir des données d'exemple** : `docker compose down -v` puis `docker compose up --build`.

### Option C – Linux en ligne de commande
```bash
sudo mysql < sql/schema.sql
sudo mysql -e "CREATE USER 'rbac'@'localhost' IDENTIFIED BY 'rbac_pass';
               GRANT SELECT,INSERT,UPDATE,DELETE ON rbac_tp.* TO 'rbac'@'localhost';"
php -S localhost:8080 -t public
```
Le compte MySQL de l'application n'a que les droits SELECT / INSERT / UPDATE / DELETE : le moindre privilège s'applique aussi à la base.

## HTTPS

Tous les échanges passent en HTTPS (TLS 1.2 / 1.3 uniquement).

| Port | Rôle |
|---|---|
| 8443 | Site en **HTTPS** |
| 8080 | HTTP : redirige automatiquement (301) vers HTTPS |
| 8081 | Adminer (outil de développement) |

Mise en œuvre :
- **Apache** (`docker/apache-ssl.conf`) : redirection HTTP → HTTPS, TLS 1.2/1.3, chiffrements modernes (ECDHE + AES-GCM / ChaCha20), HSTS.
- **Certificat** auto-signé généré à la construction de l'image (`scripts/generate-cert.sh`). En production, on utiliserait un certificat d'une autorité reconnue (Let's Encrypt).
- **PHP** (`inc/bootstrap.php`) : cookie de session `__Host-` avec `Secure`, `HttpOnly`, `SameSite=Strict` ; en-têtes `Content-Security-Policy`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`.

**En local** (`https://localhost:8443`) : le navigateur affiche un avertissement car le certificat est auto-signé → *Paramètres avancés* → *Continuer vers localhost*.

**Dans GitHub Codespaces** : le site ne tourne pas sur votre PC, `localhost` ne fonctionne donc pas dans le navigateur.
```bash
sh scripts/codespaces-env.sh      # la redirection HTTP -> HTTPS vise l'adresse publique du port 8443
docker compose up -d --build
```
Puis onglet *Ports* → clic droit sur **8443** → *Modifier le protocole du port* → **HTTPS**, puis ouvrir 🌐.

**Vérifier en ligne de commande** :
```bash
curl -I http://localhost:8080/login.php           # 301 vers https
curl -kI https://localhost:8443/login.php         # en-têtes de sécurité, cookie Secure
openssl s_client -connect localhost:8443 -tls1_1 </dev/null   # refusé
openssl s_client -connect localhost:8443 -tls1_3 </dev/null 2>/dev/null | grep -E "Protocol|Cipher"
```

**Sous XAMPP** : activer le module SSL d'Apache (fourni avec XAMPP), puis ajouter `SetEnv FORCE_HTTPS 1` dans `public/.htaccess` pour que PHP redirige toute requête HTTP vers HTTPS.

### TP – Analyse de connexions HTTPS

Fiche du TP : [`docs/TP-HTTPS.md`](docs/TP-HTTPS.md). Analyse automatique (certificat, CA, chaîne de confiance, expiration, version TLS) :
```bash
bash scripts/analyse-https.sh                              # google.com github.com cesi.fr
bash scripts/analyse-https.sh google.com localhost:8443    # comparaison avec notre site
```
Le rapport est écrit dans `docs/analyse-https.md`.

### TP – Gestion automatisée des certificats (cert-manager)

Fiche du TP : [`docs/TP-CERT-MANAGER.md`](docs/TP-CERT-MANAGER.md). Cluster Kubernetes local (k3d) + cert-manager + Traefik :
```bash
bash k8s/deploy.sh        # déploie tout (3 à 5 min)
bash k8s/verify.sh        # vérifie le certificat, la chaîne de confiance et l'accès HTTPS
bash k8s/renew-demo.sh    # montre le renouvellement
bash k8s/destroy.sh       # supprime le cluster
```
Accès : port **9443** (HTTPS) ; le port 9080 redirige vers HTTPS.

### TP – Mise en œuvre du mTLS

Fiche du TP : [`docs/TP-MTLS.md`](docs/TP-MTLS.md). Sur le cluster du TP cert-manager :
```bash
bash k8s/mtls.sh          # déploie le mTLS et vérifie l'authentification bidirectionnelle
```
`https://mtls.localhost:9443` exige un certificat client signé par la CA clients (cert-manager).

### TP – Communication sécurisée entre deux services

Fiche du TP : [`docs/TP-SERVICES-MTLS.md`](docs/TP-SERVICES-MTLS.md). `service-commandes` appelle `api-paiement` en mTLS (certificats client / serveur émis par cert-manager) :
```bash
bash k8s/services-mtls.sh
```

### TP – Sécurisation d'une API avec JWT et OAuth2 / OIDC

Fiche du TP : [`docs/TP-JWT-OAUTH2.md`](docs/TP-JWT-OAUTH2.md). L'application devient serveur d'autorisation OpenID Connect
(jetons JWT RS256) et API protégée. Menus **OAuth2 / OIDC** et **Outil JWT** ; en ligne de commande :
```bash
docker compose exec -T db mariadb -uroot -proot < sql/migration_002_oauth.sql   # une fois, base existante
docker compose up -d --build
bash scripts/oauth-demo.sh
```

## Mot de passe oublié

**Depuis le site (administrateur)** : *Utilisateurs* → **Réinitialiser le mot de passe** (page `reset_password.php`).
- soit un mot de passe temporaire est généré et affiché une seule fois,
- soit l'administrateur en saisit un.
Même chose à la **création** d'un compte. Par défaut, l'utilisateur doit changer le mot de passe transmis à sa prochaine connexion (`change_password.php`) : il ne peut ouvrir aucune autre page avant.

**En ligne de commande** (si l'administrateur lui-même a oublié son mot de passe) :
```bash
docker compose exec app php scripts/reset-password.php amartin               # Docker
php scripts/reset-password.php amartin                                       # sans Docker
php scripts/reset-password.php amartin MonNouveauMdp1                        # mot de passe choisi
```

Règles : 8 caractères minimum, une minuscule, une majuscule, un chiffre. Chaque réinitialisation est inscrite au journal.

**Base créée avant cette fonctionnalité** : ajouter la colonne une fois.
```bash
docker compose exec -T db mariadb -uroot -proot < sql/migration_001_reset_password.sql
```

## Comptes de test

| Identifiant | Mot de passe | Rôle | Particularité |
|---|---|---|---|
| amartin | Admin123! | Administrateur | Accès à la console |
| bdiallo | Rh123! | RH | Lit/écrit les dossiers du personnel |
| cpetit | Dev123! | Développeur | Lit la prod, écrit sur le dépôt de code |
| dnguyen | Invite123! | Invité | **Compte désactivé** : connexion refusée |

## Règles de décision (`decide()` dans `inc/bootstrap.php`)

Tout est refusé par défaut. Les règles sont appliquées dans cet ordre :
1. compte désactivé → **refus**
2. ressource verrouillée et aucun rôle « administrer » dessus → **refus**
3. au moins un rôle de l'utilisateur accorde l'action → **autorisé**
4. sinon → **refus**

La console d'administration est elle-même une ressource (id 1, verrouillée) : l'application se protège avec son propre modèle RBAC.

## Scénarios de vérification (pour le compte rendu)

| # | Connecté en | Action | Résultat attendu |
|---|---|---|---|
| 1 | dnguyen | Connexion | Refusée : compte désactivé |
| 2 | bdiallo | Ouvrir `users.php` | 403 : console verrouillée |
| 3 | bdiallo | Écrire sur « Dossiers du personnel » | Autorisé (rôle RH) |
| 4 | bdiallo | Supprimer sur « Dossiers du personnel » | 403 |
| 5 | cpetit | Ouvrir « Sauvegardes » | 403 : ressource verrouillée |
| 6 | cpetit | Écrire sur « Serveur de production » | Refusé : le rôle Développeur n'a que « lire » |
| 7 | amartin | Retirer son propre rôle Administrateur | Refusé par le garde-fou |
| 8 | amartin | Créer un utilisateur « Invité » puis se connecter avec | Seul le Wiki interne est accessible en lecture |

Chaque test apparaît dans `audit.php` (filtre « Refusés »).

## Sécurité mise en œuvre
- **HTTPS obligatoire** : redirection HTTP → HTTPS, TLS 1.2/1.3, HSTS
- Cookie de session `__Host-`, `Secure`, `HttpOnly`, `SameSite=Strict`
- En-têtes CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy
- Mots de passe hachés (`password_hash` / bcrypt)
- Requêtes préparées PDO (pas d'injection SQL)
- Échappement HTML de toutes les sorties (pas de XSS)
- Jeton CSRF sur tous les formulaires POST
- `session_regenerate_id` à la connexion, cookie HttpOnly et SameSite
- Limite de 5 tentatives de connexion par session
- Contrôle d'accès **côté serveur** sur chaque page et chaque action
- Garde-fou : impossible de supprimer le dernier accès administrateur
- Journal d'audit de toutes les décisions

## Captures d'écran

| | |
|---|---|
| Connexion ![](docs/captures/1-connexion.png) | Compte désactivé ![](docs/captures/2-compte-desactive.png) |
| Espace administrateur ![](docs/captures/3-espace-admin.png) | Utilisateurs ![](docs/captures/4-utilisateurs.png) |
| Rôles ![](docs/captures/5-roles.png) | Ressources ![](docs/captures/6-ressources.png) |
| Vérification ![](docs/captures/7-verification.png) | Accès refusé (403) ![](docs/captures/8-acces-refuse-403.png) |
| Journal ![](docs/captures/9-journal.png) | Changement obligatoire ![](docs/captures/10-changement-mot-de-passe-obligatoire.png) |
