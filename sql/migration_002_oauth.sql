-- =====================================================================
--  TP – JWT et OAuth2 / OpenID Connect
--  Tables du serveur d'autorisation. À exécuter UNE fois sur une base
--  existante (une base neuve créée avec schema.sql les contient déjà).
-- =====================================================================
SET NAMES utf8mb4;
USE rbac_tp;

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
