-- À exécuter UNE fois sur une base déjà créée avant l'ajout de la réinitialisation
-- (une base neuve créée avec schema.sql contient déjà la colonne).
USE rbac_tp;
ALTER TABLE users
  ADD COLUMN IF NOT EXISTS must_change_password TINYINT(1) NOT NULL DEFAULT 0 AFTER active;
