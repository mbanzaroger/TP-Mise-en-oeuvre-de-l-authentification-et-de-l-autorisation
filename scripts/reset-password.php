<?php
// =====================================================================
//  Réinitialisation d'un mot de passe en ligne de commande.
//  Utile si l'administrateur lui-même a oublié son mot de passe.
//
//  Usage :
//    php scripts/reset-password.php <login>              -> mot de passe temporaire généré
//    php scripts/reset-password.php <login> <motdepasse> -> mot de passe choisi
//  Avec Docker :
//    docker compose exec app php scripts/reset-password.php amartin
// =====================================================================
if (PHP_SAPI !== 'cli') { http_response_code(403); exit("Script réservé à la ligne de commande.\n"); }
require __DIR__ . '/../inc/bootstrap.php';

$login = $argv[1] ?? null;
if (!$login) {
    fwrite(STDERR, "Usage : php scripts/reset-password.php <login> [nouveau_mot_de_passe]\n\nComptes :\n");
    foreach (q('SELECT login, full_name, active FROM users ORDER BY login') as $u)
        fwrite(STDERR, sprintf("  %-12s %s%s\n", $u['login'], $u['full_name'], $u['active'] ? '' : ' (désactivé)'));
    exit(1);
}

$u = q('SELECT * FROM users WHERE login = ?', [$login])->fetch();
if (!$u) { fwrite(STDERR, "Utilisateur « $login » introuvable.\n"); exit(1); }

$pass = $argv[2] ?? temp_password();
if ($err = password_error($pass)) { fwrite(STDERR, "$err\n"); exit(1); }

reset_password((int)$u['id'], $pass, true);
q('INSERT INTO audit_log (actor, subject, action, resource, allowed, reason) VALUES (?,?,?,?,?,?)',
    ['cli', $login, 'reinit_mdp', 'Compte utilisateur', 1, 'Mot de passe réinitialisé en ligne de commande']);

echo "Mot de passe de « $login » réinitialisé.\n";
echo "Nouveau mot de passe : $pass\n";
echo "L'utilisateur devra le changer à sa prochaine connexion.\n";
if (!$u['active']) echo "Attention : ce compte est désactivé, il faut aussi le réactiver.\n";
