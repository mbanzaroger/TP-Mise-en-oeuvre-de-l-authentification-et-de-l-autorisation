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
