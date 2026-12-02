<?php
// Objectif 1 : créer des utilisateurs (et gérer leur statut)
require __DIR__ . '/../inc/bootstrap.php';
$me = require_perm(ADMIN_RESOURCE, 'administrer');

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $op = $_POST['op'] ?? '';
    if ($op === 'create') {
        $name  = trim($_POST['full_name'] ?? '');
        $login = strtolower(trim($_POST['login'] ?? ''));
        $pass  = $_POST['password'] ?? '';
        if (!preg_match('/^[a-z0-9._-]{2,30}$/', $login) || $name === '') {
            flash('Nom ou identifiant invalide (minuscules, chiffres, . _ -).', 'no');
        } elseif (strlen($pass) < 8) {
            flash('Le mot de passe doit faire au moins 8 caractères.', 'no');
        } elseif (q('SELECT 1 FROM users WHERE login = ?', [$login])->fetch()) {
            flash('Cet identifiant existe déjà.', 'no');
        } else {
            db()->beginTransaction();
            q('INSERT INTO users (full_name, login, password_hash) VALUES (?,?,?)',
                [$name, $login, password_hash($pass, PASSWORD_DEFAULT)]);
            $uid = (int)db()->lastInsertId();
            foreach ((array)($_POST['roles'] ?? []) as $rid)
                q('INSERT INTO user_roles VALUES (?,?)', [$uid, (int)$rid]);
            db()->commit();
            flash("Utilisateur « $login » créé.");
        }
    }
    $id = (int)($_POST['id'] ?? 0);
    if ($op === 'toggle') {
        if ($id === (int)$me['id']) flash('Vous ne pouvez pas désactiver votre propre compte.', 'no');
        else { q('UPDATE users SET active = 1 - active WHERE id = ?', [$id]); flash('Statut modifié.'); }
    }
    if ($op === 'delete') {
        if ($id === (int)$me['id']) flash('Vous ne pouvez pas supprimer votre propre compte.', 'no');
        else { q('DELETE FROM users WHERE id = ?', [$id]); flash('Utilisateur supprimé.'); }
    }
    if ($op === 'password') {
        $pass = $_POST['password'] ?? '';
        if (strlen($pass) < 8) flash('Mot de passe trop court (8 caractères minimum).', 'no');
        else { q('UPDATE users SET password_hash = ? WHERE id = ?', [password_hash($pass, PASSWORD_DEFAULT), $id]); flash('Mot de passe modifié.'); }
    }
    redirect('users.php');
}

$roles = q('SELECT * FROM roles ORDER BY name')->fetchAll();
$users = q("SELECT u.*, GROUP_CONCAT(r.name ORDER BY r.name SEPARATOR ', ') roles
              FROM users u LEFT JOIN user_roles ur ON ur.user_id = u.id
              LEFT JOIN roles r ON r.id = ur.role_id GROUP BY u.id ORDER BY u.login")->fetchAll();
page_start('Utilisateurs', $me);
?>
<div class="grid">
<form method="post" class="card"><?= csrf() ?><input type="hidden" name="op" value="create">
  <h2>Créer un utilisateur</h2>
  <label for="fn">Nom complet</label><input id="fn" name="full_name" required>
  <label for="lg">Identifiant</label><input id="lg" name="login" required pattern="[a-z0-9._\-]{2,30}">
  <label for="pw">Mot de passe initial</label><input id="pw" name="password" type="password" minlength="8" required>
  <label>Rôles</label>
  <div class="checks"><?php foreach ($roles as $r): ?>
    <label><input type="checkbox" name="roles[]" value="<?= $r['id'] ?>"> <?= e($r['name']) ?></label>
  <?php endforeach ?></div>
  <button class="btn">Créer</button>
</form>
<div class="card"><h2>Comptes (<?= count($users) ?>)</h2>
<table class="stack"><thead><tr><th>Identifiant</th><th>Nom</th><th>Rôles</th><th>Statut</th><th>Actions</th></tr></thead><tbody>
<?php foreach ($users as $u): ?>
<tr><td><?= e($u['login']) ?></td><td><?= e($u['full_name']) ?></td>
<td><?= $u['roles'] ? e($u['roles']) : '<span class="no">aucun</span>' ?></td>
<td><?= $u['active'] ? '<span class="yes">actif</span>' : '<span class="no">désactivé</span>' ?></td>
<td class="row">
  <form method="post"><?= csrf() ?><input type="hidden" name="id" value="<?= $u['id'] ?>">
    <button class="btn ghost small" name="op" value="toggle"><?= $u['active'] ? 'Désactiver' : 'Activer' ?></button>
    <button class="btn ghost small danger" name="op" value="delete" onclick="return confirm('Supprimer ce compte ?')">Supprimer</button></form>
  <form method="post" class="row"><?= csrf() ?><input type="hidden" name="id" value="<?= $u['id'] ?>"><input type="hidden" name="op" value="password">
    <input name="password" type="password" minlength="8" placeholder="Nouveau mot de passe" required class="small"><button class="btn ghost small">OK</button></form>
</td></tr>
<?php endforeach ?></tbody></table></div>
</div>
<?php page_end();
