<?php
// Journal : traçabilité de toutes les décisions d'accès
require __DIR__ . '/../inc/bootstrap.php';
$me = require_perm(ADMIN_RESOURCE, 'administrer');
$f = $_GET['f'] ?? '';
$where = $f === 'ok' ? 'WHERE allowed = 1' : ($f === 'no' ? 'WHERE allowed = 0' : '');
$rows = q("SELECT * FROM audit_log $where ORDER BY id DESC LIMIT 200")->fetchAll();
page_start('Journal des accès', $me);
?>
<p class="row"><a class="btn ghost small" href="audit.php">Tout</a><a class="btn ghost small" href="?f=ok">Autorisés</a><a class="btn ghost small" href="?f=no">Refusés</a></p>
<div class="card"><table class="stack"><thead><tr><th>Date</th><th>Par</th><th>Compte</th><th>Action</th><th>Ressource</th><th>Résultat</th><th>Motif</th></tr></thead><tbody>
<?php foreach ($rows as $l): ?>
<tr><td><?= e($l['at']) ?></td><td><?= e($l['actor']) ?></td><td><?= e($l['subject']) ?></td><td><?= e($l['action']) ?></td><td><?= e($l['resource']) ?></td>
<td><?= $l['allowed'] ? '<span class="yes">autorisé</span>' : '<span class="no">refusé</span>' ?></td><td><?= e($l['reason']) ?></td></tr>
<?php endforeach ?>
<?php if (!$rows): ?><tr><td colspan="7" class="note">Aucune entrée.</td></tr><?php endif ?>
</tbody></table></div>
<?php page_end();
