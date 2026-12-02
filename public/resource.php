<?php
// Accès réel à une ressource : la permission est contrôlée AVANT d'afficher quoi que ce soit.
require __DIR__ . '/../inc/bootstrap.php';
$id = (int)($_GET['id'] ?? 0);
$r = q('SELECT * FROM resources WHERE id = ?', [$id])->fetch();
if (!$r) { http_response_code(404); exit('Ressource introuvable.'); }

$u = require_perm($id, 'lire');           // 403 si pas le droit de lecture
audit($u['login'], 'lire', $r['name'], true, 'Ouverture de la ressource');

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $act = $_POST['act'] ?? '';
    require_perm($id, $act);              // chaque action est re-vérifiée côté serveur
    audit($u['login'], $act, $r['name'], true, 'Action exécutée');
    flash("Action « $act » exécutée sur « {$r['name']} » (simulation).");
    redirect("resource.php?id=$id");
}
page_start($r['name'], $u);
?>
<div class="verdict ok"><b>ACCÈS AUTORISÉ</b><p>Vous consultez « <?= e($r['name']) ?> ».</p></div>
<div class="card"><h2>Actions</h2>
<p class="note">Les boutons des actions non autorisées restent visibles pour le TP : en cliquant, le serveur renvoie une erreur 403.</p>
<form method="post" class="row"><?= csrf() ?>
<?php foreach (['ecrire', 'supprimer', 'administrer'] as $a): $ok = can($id, $a); ?>
  <button class="btn <?= $ok ? '' : 'ghost' ?>" name="act" value="<?= $a ?>"><?= ucfirst($a) ?><?= $ok ? '' : ' (non autorisé)' ?></button>
<?php endforeach ?>
</form></div>
<p><a href="index.php">← Retour</a></p>
<?php page_end();
