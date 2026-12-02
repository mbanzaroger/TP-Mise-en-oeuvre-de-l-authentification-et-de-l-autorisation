<?php
// Réinitialisation du mot de passe d'un utilisateur par l'administrateur
// (cas d'un utilisateur qui a oublié son mot de passe)
require __DIR__ . '/../inc/bootstrap.php';
$me = require_perm(ADMIN_RESOURCE, 'administrer');

$id = (int)($_GET['id'] ?? $_POST['id'] ?? 0);
$users = q('SELECT id, login, full_name FROM users ORDER BY login')->fetchAll();
$target = q('SELECT * FROM users WHERE id = ?', [$id])->fetch();
$shown = null;   // mot de passe temporaire à afficher une seule fois

if ($_SERVER['REQUEST_METHOD'] === 'POST' && $target) {
    $mode = $_POST['mode'] ?? 'temp';
    $mustChange = isset($_POST['must_change']);
    if ($mode === 'manual') {
        $pass = $_POST['password'] ?? '';
        if ($err = password_error($pass)) { flash($err, 'no'); redirect("reset_password.php?id=$id"); }
        if ($pass !== ($_POST['confirm'] ?? '')) { flash('Les deux mots de passe ne correspondent pas.', 'no'); redirect("reset_password.php?id=$id"); }
    } else {
        $pass = $shown = temp_password();
    }
    reset_password($id, $pass, $mustChange);
    audit($target['login'], 'reinit_mdp', 'Compte utilisateur', true,
        'Mot de passe réinitialisé par ' . $me['login'] . ($mustChange ? ' (changement obligatoire)' : ''));
    if (!$shown) { flash("Mot de passe de « {$target['login']} » modifié."); redirect('users.php'); }
}

page_start('Réinitialiser un mot de passe', $me);
?>
<div class="grid">
<form method="get" class="card">
  <h2>1. Choisir l'utilisateur</h2>
  <label for="id">Utilisateur</label>
  <select id="id" name="id" onchange="this.form.submit()">
    <option value="">— choisir —</option>
    <?php foreach ($users as $u): ?>
    <option value="<?= $u['id'] ?>" <?= $id == $u['id'] ? 'selected' : '' ?>><?= e($u['login'] . ' — ' . $u['full_name']) ?></option>
    <?php endforeach ?>
  </select>
  <noscript><button class="btn">Choisir</button></noscript>
  <p class="note">Le mot de passe actuel n'est jamais affiché : il est stocké chiffré (bcrypt) et ne peut pas être relu, seulement remplacé.</p>
</form>

<?php if ($shown): ?>
<div class="card">
  <div class="verdict ok"><b>Mot de passe temporaire</b>
    <p style="font-size:28px;color:var(--ink);font-family:monospace;user-select:all"><?= e($shown) ?></p>
    <p>Transmettez-le à <b><?= e($target['login']) ?></b> par un canal sûr (en main propre, par téléphone).<br>
    Il ne sera plus affiché après avoir quitté cette page.</p></div>
  <a class="btn" href="users.php">Retour aux utilisateurs</a>
</div>
<?php elseif ($target): ?>
<form method="post" class="card"><?= csrf() ?><input type="hidden" name="id" value="<?= $target['id'] ?>">
  <h2>2. Nouveau mot de passe pour « <?= e($target['login']) ?> »</h2>
  <label class="inline"><input type="radio" name="mode" value="temp" checked> Générer un mot de passe temporaire (recommandé)</label>
  <label class="inline"><input type="radio" name="mode" value="manual"> Saisir un mot de passe</label>
  <label for="pw">Nouveau mot de passe (si saisie manuelle)</label>
  <input id="pw" name="password" type="password" autocomplete="new-password">
  <label for="pw2">Confirmation</label>
  <input id="pw2" name="confirm" type="password" autocomplete="new-password">
  <p class="note">8 caractères minimum, avec une minuscule, une majuscule et un chiffre.</p>
  <label class="inline"><input type="checkbox" name="must_change" checked> Obliger l'utilisateur à changer ce mot de passe à sa prochaine connexion</label>
  <button class="btn">Réinitialiser le mot de passe</button>
</form>
<?php endif ?>
</div>
<?php page_end();
