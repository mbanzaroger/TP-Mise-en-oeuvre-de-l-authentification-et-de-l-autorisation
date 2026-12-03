-- =====================================================================
--  TP Contrôle d'accès par rôles (RBAC) — schéma MySQL / MariaDB
--  Comptes de test (mot de passe) :
--    amartin / Admin123!   (Administrateur)
--    bdiallo / Rh123!      (RH)
--    cpetit  / Dev123!     (Développeur)
--    dnguyen / Invite123!  (Invité, compte DÉSACTIVÉ)
-- =====================================================================
SET NAMES utf8mb4;
DROP DATABASE IF EXISTS rbac_tp;
CREATE DATABASE rbac_tp CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
USE rbac_tp;

-- 1. Utilisateurs
CREATE TABLE users (
  id            INT AUTO_INCREMENT PRIMARY KEY,
  full_name     VARCHAR(100) NOT NULL,
  login         VARCHAR(30)  NOT NULL UNIQUE,
  password_hash VARCHAR(255) NOT NULL,
  active        TINYINT(1)   NOT NULL DEFAULT 1,
  must_change_password TINYINT(1) NOT NULL DEFAULT 0,   -- 1 = doit changer son mot de passe à la connexion
  created_at    DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB;

-- 2. Rôles et attribution (N-N)
CREATE TABLE roles (
  id          INT AUTO_INCREMENT PRIMARY KEY,
  name        VARCHAR(50)  NOT NULL UNIQUE,
  description VARCHAR(255) NOT NULL DEFAULT ''
) ENGINE=InnoDB;

CREATE TABLE user_roles (
  user_id INT NOT NULL,
  role_id INT NOT NULL,
  PRIMARY KEY (user_id, role_id),
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
  FOREIGN KEY (role_id) REFERENCES roles(id) ON DELETE CASCADE
) ENGINE=InnoDB;

-- 3. Ressources et permissions (rôle x ressource x action)
CREATE TABLE resources (
  id     INT AUTO_INCREMENT PRIMARY KEY,
  name   VARCHAR(100) NOT NULL UNIQUE,
  locked TINYINT(1)   NOT NULL DEFAULT 0   -- 1 = réservé aux rôles ayant "administrer"
) ENGINE=InnoDB;

CREATE TABLE permissions (
  role_id     INT NOT NULL,
  resource_id INT NOT NULL,
  action      ENUM('lire','ecrire','supprimer','administrer') NOT NULL,
  PRIMARY KEY (role_id, resource_id, action),
  FOREIGN KEY (role_id)     REFERENCES roles(id)     ON DELETE CASCADE,
  FOREIGN KEY (resource_id) REFERENCES resources(id) ON DELETE CASCADE
) ENGINE=InnoDB;

-- 4. Journal des vérifications (traçabilité)
CREATE TABLE audit_log (
  id         INT AUTO_INCREMENT PRIMARY KEY,
  at         DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
  actor      VARCHAR(30)  NOT NULL,          -- qui a fait la demande
  subject    VARCHAR(30)  NOT NULL,          -- pour quel compte
  action     VARCHAR(20)  NOT NULL,
  resource   VARCHAR(100) NOT NULL,
  allowed    TINYINT(1)   NOT NULL,
  reason     VARCHAR(255) NOT NULL
) ENGINE=InnoDB;

-- ---------------------------------------------------------------------
-- Données d'exemple
-- ---------------------------------------------------------------------
INSERT INTO users (id, full_name, login, password_hash, active) VALUES
 (1,'Alice Martin','amartin','$2y$10$a3tck3TdFmNcCaJVnIyJ3uuGZP1PJEDkzfrEe2ue1ihviV2AoughG',1),
 (2,'Bruno Diallo','bdiallo','$2y$10$Kf0QRlFMg5kAVrvoh3wgsOnHB9d3aeKEoAYwr7cekpfNb7aW2kQzK',1),
 (3,'Chloé Petit','cpetit','$2y$10$Hf.NcdcZpatDiEnX5YCir.hdQlDGRkYi4eh9nA7VHDHK4oQHSocPC',1),
 (4,'David Nguyen','dnguyen','$2y$10$y49nAmRSE/K5vMUJCjvHFev.SwCKQCK9AbKg427j7yHOiKxZQN7mK',0);

INSERT INTO roles (id, name, description) VALUES
 (1,'Administrateur','Gestion complète du SI'),
 (2,'RH','Gestion du personnel'),
 (3,'Développeur','Accès aux environnements techniques'),
 (4,'Invité','Lecture seule limitée');

INSERT INTO user_roles VALUES (1,1),(2,2),(3,3),(4,4);

-- La ressource n°1 protège l'application elle-même :
-- seuls les rôles qui ont "administrer" dessus accèdent à la console.
INSERT INTO resources (id, name, locked) VALUES
 (1,'Console d''administration',1),
 (2,'Dossiers du personnel',0),
 (3,'Serveur de production',0),
 (4,'Dépôt de code',0),
 (5,'Wiki interne',0),
 (6,'Sauvegardes',1);

-- Administrateur : tous les droits partout
INSERT INTO permissions (role_id, resource_id, action)
SELECT 1, r.id, a.action FROM resources r
CROSS JOIN (SELECT 'lire' action UNION SELECT 'ecrire' UNION SELECT 'supprimer' UNION SELECT 'administrer') a;

INSERT INTO permissions VALUES
 (2,2,'lire'),(2,2,'ecrire'),(2,5,'lire'),          -- RH
 (3,3,'lire'),(3,4,'lire'),(3,4,'ecrire'),          -- Développeur
 (3,5,'lire'),(3,5,'ecrire'),
 (4,5,'lire');                                       -- Invité

-- ---------------------------------------------------------------------
-- OAuth2 / OpenID Connect (voir sql/migration_002_oauth.sql)
-- ---------------------------------------------------------------------

-- Applications clientes enregistrées auprès du serveur d'autorisation
CREATE TABLE IF NOT EXISTS oauth_clients (
  client_id     VARCHAR(50)  PRIMARY KEY,
  name          VARCHAR(100) NOT NULL,
  secret_hash   VARCHAR(255) NOT NULL,          -- secret haché (bcrypt), jamais en clair
  redirect_paths VARCHAR(500) NOT NULL DEFAULT '', -- chemins de retour autorisés, séparés par des espaces
  grant_types   VARCHAR(100) NOT NULL,          -- authorization_code, client_credentials
  scopes        VARCHAR(255) NOT NULL           -- scopes que ce client peut obtenir
) ENGINE=InnoDB;

-- Codes d'autorisation : usage unique, durée de vie 60 s
CREATE TABLE IF NOT EXISTS oauth_codes (
  code_hash      CHAR(64)     PRIMARY KEY,      -- SHA-256 du code (le code n'est pas stocké)
  client_id      VARCHAR(50)  NOT NULL,
  user_id        INT          NOT NULL,
  redirect_uri   VARCHAR(500) NOT NULL,
  scope          VARCHAR(255) NOT NULL,
  nonce          VARCHAR(255) NULL,
  code_challenge VARCHAR(128) NOT NULL,         -- PKCE (S256)
  expires_at     DATETIME     NOT NULL,
  used           TINYINT(1)   NOT NULL DEFAULT 0,
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB;

-- Clés RSA de signature des JWT (la clé publique est publiée dans le JWKS)
CREATE TABLE IF NOT EXISTS jwk_keys (
  kid         VARCHAR(40) PRIMARY KEY,
  private_pem TEXT        NOT NULL,
  public_pem  TEXT        NOT NULL,
  created_at  DATETIME    NOT NULL DEFAULT CURRENT_TIMESTAMP,
  active      TINYINT(1)  NOT NULL DEFAULT 1
) ENGINE=InnoDB;

-- Clients de démonstration
--   portail-rbac      : application web (Authorization Code + PKCE), secret « portail-secret »
--   service-commandes : service sans utilisateur (Client Credentials), secret « commandes-secret »
INSERT IGNORE INTO oauth_clients VALUES
 ('portail-rbac', 'Portail RBAC (application cliente)', '$2y$10$8EZk/4.AXfedWl4DMJRzaOUkRMT4kH6.QLv06QOa79LIKqP324VpG',
  '/client/callback.php', 'authorization_code', 'openid profile email roles api.read api.admin'),
 ('service-commandes', 'Service commandes', '$2y$10$Pu4VRdkJR2Y2uHg/Tnef4u5MgqCwZVHPIk/Rd0KcptZTAiOdSpyQG',
  '', 'client_credentials', 'api.read paiement.write');
