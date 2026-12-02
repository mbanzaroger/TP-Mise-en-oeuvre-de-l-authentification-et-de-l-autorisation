<?php
// Objectif 4 : vérifier les permissions
require __DIR__ . '/../inc/bootstrap.php';
$me = require_perm(ADMIN_RESOURCE, 'administrer');

$users = q('SELECT * FROM users ORDER BY login')->fetchAll();
$resources = q('SELECT * FROM resources ORDER BY name')->fetchAll();
$sel = ['u' => (int)($_GET['u'] ?? 0), 'r' => (int)($_GET['r'] ?? 0), 'a' => $_GET['a'] ?? 'lire'];
$verdict = null;
if ($sel['u'] && $sel['r']) {
    $verdict = decide($sel['u'], $sel['r'], $sel['a']);
    $ul = q('SELECT login FROM users WHERE id = ?', [$sel['u']])->fetchColumn();
    $rn = q('SELECT name FROM resources WHERE id = ?', [$sel['r']])->fetchColumn();
    if ($ul && $rn) audit($ul, $sel['a'], $rn, $verdict[0], 'Test : ' . $verdict[1]);
}
$abbr = ['lire' => 'L', 'ecrire' => 'É', 'supprimer' => 'S', 'administrer' => 'A'];
page_start('Vérification des permissions', $me);
?>
<div class="grid">
<form class="card" method="get">
  <h2>Tester un accès</h2>
  <label for="u">Utilisateur</label><select id="u" name="u"><?php foreach ($users as $u): ?><option value="<?= $u['id'] ?>" <?= $sel['u'] == $u['id'] ? 'selected' : '' ?>><?= e($u['login'] . ' — ' . $u['full_name']) ?></option><?php endforeach ?></select>
  <label for="r">Ressource</label><select id="r" name="r"><?php foreach ($resources as $r): ?><option value="<?= $r['id'] ?>" <?= $sel['r'] == $r['id'] ? 'selected' : '' ?>><?= e($r['name']) ?></option><?php endforeach ?></select>
  <label for="a">Action</label><select id="a" name="a"><?php foreach (ACTIONS as $a): ?><option <?= $sel['a'] === $a ? 'selected' : '' ?>><?= $a ?></option><?php endforeach ?></select>
  <button class="btn">Vérifier</button>
  <?php if ($verdict): ?>
  <div class="verdict <?= $verdict[0] ? 'ok' : 'no' ?>"><b><?= $verdict[0] ? 'AUTORISÉ' : 'REFUSÉ' ?></b><p><?= e($verdict[1]) ?></p></div>
  <?php endif ?>
</form>
<div class="card"><h2>Permissions effectives</h2>
<p class="note">Résultat réel du moteur de décision (rôles + verrouillage + statut du compte).</p>
<div class="scroll"><table><thead><tr><th>Utilisateur</th><?php foreach ($resources as $r): ?><th><?= e($r['name']) ?></th><?php endforeach ?></tr></thead><tbody>
<?php foreach ($users as $u): ?><tr><td><?= e($u['login']) ?><?= $u['active'] ? '' : ' <span class="no">(inactif)</span>' ?></td>
<?php foreach ($resources as $r): $g = array_filter(ACTIONS, fn($a) => decide((int)$u['id'], (int)$r['id'], $a)[0]); ?>
<td><?= $g ? implode('', array_map(fn($a) => '<span class="tag">' . $abbr[$a] . '</span>', $g)) : '<span class="no">—</span>' ?></td>
<?php endforeach ?></tr><?php endforeach ?>
</tbody></table></div>
<p class="note">L = lire · É = écrire · S = supprimer · A = administrer</p></div>
</div>
<?php page_end();
