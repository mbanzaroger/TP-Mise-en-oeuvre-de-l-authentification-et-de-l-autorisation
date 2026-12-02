<?php
// Objectif 3 : restreindre l'accès aux ressources (matrice rôle x action)
require __DIR__ . '/../inc/bootstrap.php';
$me = require_perm(ADMIN_RESOURCE, 'administrer');

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $op = $_POST['op'] ?? '';
    $id = (int)($_POST['id'] ?? 0);
    if ($op === 'create') {
        $name = trim($_POST['name'] ?? '');
        if ($name === '' || q('SELECT 1 FROM resources WHERE name = ?', [$name])->fetch()) { flash('Nom vide ou déjà utilisé.', 'no'); redirect('resources.php'); }
        q('INSERT INTO resources (name) VALUES (?)', [$name]);
        $id = (int)db()->lastInsertId();
        flash("Ressource créée. Par défaut, personne n'y a accès.");
    }
    if ($op === 'delete') {
        if ($id === ADMIN_RESOURCE) flash('La console d\'administration ne peut pas être supprimée.', 'no');
        else { q('DELETE FROM resources WHERE id = ?', [$id]); flash('Ressource supprimée.'); $id = 0; }
    }
    if ($op === 'acl') {
        db()->beginTransaction();
        q('UPDATE resources SET locked = ? WHERE id = ?', [isset($_POST['locked']) ? 1 : 0, $id]);
        q('DELETE FROM permissions WHERE resource_id = ?', [$id]);
        foreach ((array)($_POST['p'] ?? []) as $pair) {
            [$rid, $act] = explode('|', $pair);
            if (in_array($act, ACTIONS, true)) q('INSERT INTO permissions VALUES (?,?,?)', [(int)$rid, $id, $act]);
        }
        if (!can(ADMIN_RESOURCE, 'administrer')) { db()->rollBack(); flash('Refusé : vous perdriez l\'accès à la console.', 'no'); }
        else { db()->commit(); flash('Droits enregistrés.'); }
    }
    redirect('resources.php' . ($id ? "?id=$id" : ''));
}

$resources = q('SELECT * FROM resources ORDER BY name')->fetchAll();
$roles = q('SELECT * FROM roles ORDER BY name')->fetchAll();
$cur = q('SELECT * FROM resources WHERE id = ?', [(int)($_GET['id'] ?? $resources[0]['id'] ?? 0)])->fetch();
$acl = [];
if ($cur) foreach (q('SELECT * FROM permissions WHERE resource_id = ?', [$cur['id']]) as $p) $acl[$p['role_id'] . '|' . $p['action']] = true;
page_start('Ressources', $me);
?>
<div class="grid">
<div>
<form method="post" class="card"><?= csrf() ?><input type="hidden" name="op" value="create">
  <h2>Ajouter une ressource</h2>
  <label for="sn">Nom</label><input id="sn" name="name" required maxlength="100">
  <button class="btn">Ajouter</button>
</form>
<div class="card"><h2>Ressources</h2>
<?php foreach ($resources as $r): ?>
  <a class="item<?= $cur && $cur['id'] == $r['id'] ? ' on' : '' ?>" href="?id=<?= $r['id'] ?>"><?= e($r['name']) ?><?= $r['locked'] ? ' · verrouillée' : '' ?></a>
<?php endforeach ?></div>
</div>
<?php if ($cur): ?>
<form method="post" class="card"><?= csrf() ?><input type="hidden" name="id" value="<?= $cur['id'] ?>">
<h2>Droits sur « <?= e($cur['name']) ?> »</h2>
<label class="inline"><input type="checkbox" name="locked" <?= $cur['locked'] ? 'checked' : '' ?>> Ressource verrouillée (réservée aux rôles « administrer »)</label>
<div class="scroll"><table><thead><tr><th>Rôle</th><?php foreach (ACTIONS as $a): ?><th class="c"><?= $a ?></th><?php endforeach ?></tr></thead><tbody>
<?php foreach ($roles as $ro): ?><tr><td><?= e($ro['name']) ?></td>
<?php foreach (ACTIONS as $a): $k = $ro['id'] . '|' . $a; ?>
<td class="c"><input type="checkbox" name="p[]" value="<?= $k ?>" <?= isset($acl[$k]) ? 'checked' : '' ?> aria-label="<?= e("$a pour {$ro['name']}") ?>"></td>
<?php endforeach ?></tr><?php endforeach ?>
</tbody></table></div>
<div class="row between">
  <button class="btn" name="op" value="acl">Enregistrer les droits</button>
  <?php if ($cur['id'] != ADMIN_RESOURCE): ?><button class="btn ghost danger" name="op" value="delete" onclick="return confirm('Supprimer cette ressource ?')">Supprimer la ressource</button><?php endif ?>
</div>
<p class="note">Case vide = refus. Principe du moindre privilège : n'accordez que ce qui est nécessaire.</p>
</form>
<?php endif ?>
</div>
<?php page_end();
