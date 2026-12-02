<?php
// Objectif 2 : définir des rôles et les attribuer aux utilisateurs
require __DIR__ . '/../inc/bootstrap.php';
$me = require_perm(ADMIN_RESOURCE, 'administrer');

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $op = $_POST['op'] ?? '';
    if ($op === 'create') {
        $name = trim($_POST['name'] ?? '');
        if ($name === '' || q('SELECT 1 FROM roles WHERE name = ?', [$name])->fetch()) flash('Nom vide ou déjà utilisé.', 'no');
        else { q('INSERT INTO roles (name, description) VALUES (?,?)', [$name, trim($_POST['description'] ?? '')]); flash("Rôle « $name » créé. Donnez-lui des droits dans « Ressources »."); }
    }
    if ($op === 'delete') {
        q('DELETE FROM roles WHERE id = ?', [(int)$_POST['id']]);
        flash('Rôle supprimé (ses attributions et permissions aussi).');
    }
    if ($op === 'assign') {
        db()->beginTransaction();
        q('DELETE FROM user_roles');
        foreach ((array)($_POST['ur'] ?? []) as $pair) {
            [$u, $r] = array_map('intval', explode('-', $pair));
            q('INSERT INTO user_roles VALUES (?,?)', [$u, $r]);
        }
        // Garde-fou : il doit rester au moins un administrateur actif de la console
        if (!can(ADMIN_RESOURCE, 'administrer')) { db()->rollBack(); flash('Refusé : vous retireriez vos propres droits d\'administration.', 'no'); }
        else { db()->commit(); flash('Attributions enregistrées.'); }
    }
    redirect('roles.php');
}

$roles = q('SELECT r.*, COUNT(ur.user_id) n FROM roles r LEFT JOIN user_roles ur ON ur.role_id = r.id GROUP BY r.id ORDER BY r.name')->fetchAll();
$users = q('SELECT * FROM users ORDER BY login')->fetchAll();
$has = [];
foreach (q('SELECT * FROM user_roles') as $x) $has[$x['user_id'] . '-' . $x['role_id']] = true;
page_start('Rôles', $me);
?>
<div class="grid">
<div>
<form method="post" class="card"><?= csrf() ?><input type="hidden" name="op" value="create">
  <h2>Définir un rôle</h2>
  <label for="rn">Nom</label><input id="rn" name="name" required maxlength="50">
  <label for="rd">Description</label><input id="rd" name="description" maxlength="255">
  <button class="btn">Créer le rôle</button>
</form>
<div class="card"><h2>Rôles existants</h2>
<?php foreach ($roles as $r): ?>
<form method="post" class="row between"><?= csrf() ?><input type="hidden" name="id" value="<?= $r['id'] ?>">
  <span><b><?= e($r['name']) ?></b> · <?= (int)$r['n'] ?> utilisateur(s)<br><small class="note"><?= e($r['description']) ?></small></span>
  <button class="btn ghost small danger" name="op" value="delete" onclick="return confirm('Supprimer ce rôle ?')">Supprimer</button>
</form>
<?php endforeach ?></div>
</div>
<form method="post" class="card"><?= csrf() ?><input type="hidden" name="op" value="assign">
<h2>Attribution des rôles</h2>
<div class="scroll"><table><thead><tr><th>Utilisateur</th><?php foreach ($roles as $r): ?><th class="c"><?= e($r['name']) ?></th><?php endforeach ?></tr></thead><tbody>
<?php foreach ($users as $u): ?><tr><td><?= e($u['login']) ?></td>
<?php foreach ($roles as $r): $k = $u['id'] . '-' . $r['id']; ?>
<td class="c"><input type="checkbox" name="ur[]" value="<?= $k ?>" <?= isset($has[$k]) ? 'checked' : '' ?> aria-label="<?= e($r['name'] . ' pour ' . $u['login']) ?>"></td>
<?php endforeach ?></tr><?php endforeach ?>
</tbody></table></div>
<button class="btn">Enregistrer les attributions</button>
<p class="note">On attribue des rôles, jamais des droits individuels : c'est le principe du RBAC.</p>
</form>
</div>
<?php page_end();
