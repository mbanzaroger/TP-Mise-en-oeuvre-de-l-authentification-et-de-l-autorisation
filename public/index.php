<?php
// Espace personnel : ce que l'utilisateur connecté peut faire, ressource par ressource
require __DIR__ . '/../inc/bootstrap.php';
$u = require_login();
$roles = q('SELECT ro.name FROM user_roles ur JOIN roles ro ON ro.id = ur.role_id WHERE ur.user_id = ?',
    [$u['id']])->fetchAll(PDO::FETCH_COLUMN);
$resources = q('SELECT * FROM resources ORDER BY name')->fetchAll();
page_start('Bonjour ' . $u['full_name'], $u);
?>
<p>Vos rôles :
<?php foreach ($roles as $r): ?><span class="tag"><?= e($r) ?></span><?php endforeach ?>
<?= $roles ? '' : '<span class="no">aucun</span>' ?></p>

<div class="card"><h2>Vos accès</h2>
<table class="stack"><thead><tr><th>Ressource</th><?php foreach (ACTIONS as $a): ?><th class="c"><?= $a ?></th><?php endforeach ?><th></th></tr></thead><tbody>
<?php foreach ($resources as $r): ?>
<tr><td><?= e($r['name']) ?><?= $r['locked'] ? ' <span class="tag">verrouillée</span>' : '' ?></td>
<?php foreach (ACTIONS as $a): $ok = can((int)$r['id'], $a); ?>
  <td class="c" data-l="<?= $a ?>"><?= $ok ? '<span class="yes">✓</span>' : '<span class="no">✗</span>' ?></td>
<?php endforeach ?>
<td><a class="btn ghost small" href="resource.php?id=<?= $r['id'] ?>">Ouvrir</a></td></tr>
<?php endforeach ?>
</tbody></table></div>
<?php page_end();
