<?php
// Changement de mot de passe par l'utilisateur lui-même
// (obligatoire après une réinitialisation par l'administrateur)
require __DIR__ . '/../inc/bootstrap.php';
$u = require_login();

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $new = $_POST['new'] ?? '';
    if (!password_verify($_POST['current'] ?? '', $u['password_hash'])) {
        flash('Mot de passe actuel incorrect.', 'no');
    } elseif ($err = password_error($new)) {
        flash($err, 'no');
    } elseif ($new !== ($_POST['confirm'] ?? '')) {
        flash('Les deux mots de passe ne correspondent pas.', 'no');
    } elseif (password_verify($new, $u['password_hash'])) {
        flash('Le nouveau mot de passe doit être différent de l\'ancien.', 'no');
    } else {
        reset_password((int)$u['id'], $new, false);
        session_regenerate_id(true);
        audit($u['login'], 'changement_mdp', 'Compte utilisateur', true, 'Mot de passe changé par l\'utilisateur');
        flash('Mot de passe modifié.');
        redirect('index.php');
    }
    redirect('change_password.php');
}
page_start('Changer mon mot de passe', $u);
?>
<?php if ($u['must_change_password']): ?>
<p class="flash no">Votre mot de passe vous a été transmis par un administrateur. Pour votre sécurité, choisissez votre propre mot de passe avant de continuer.</p>
<?php endif ?>
<form method="post" class="card narrow"><?= csrf() ?>
  <label for="cur">Mot de passe actuel (ou temporaire)</label>
  <input id="cur" name="current" type="password" required autocomplete="current-password">
  <label for="new">Nouveau mot de passe</label>
  <input id="new" name="new" type="password" required autocomplete="new-password">
  <label for="conf">Confirmation</label>
  <input id="conf" name="confirm" type="password" required autocomplete="new-password">
  <p class="note">8 caractères minimum, avec une minuscule, une majuscule et un chiffre.</p>
  <button class="btn">Enregistrer</button>
</form>
<?php page_end();
