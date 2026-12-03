<?php
require __DIR__ . '/../inc/bootstrap.php';
if (current_user()) redirect('index.php');

$err = '';
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $_SESSION['tries'] = ($_SESSION['tries'] ?? 0) + 1;
    $login = trim($_POST['login'] ?? '');
    $u = q('SELECT * FROM users WHERE login = ?', [$login])->fetch();
    if ($_SESSION['tries'] > 5) {
        $err = 'Trop de tentatives. Réessayez plus tard.';
    } elseif (!$u || !password_verify($_POST['password'] ?? '', $u['password_hash'])) {
        $err = 'Identifiant ou mot de passe incorrect.';
        audit($login ?: '?', 'connexion', 'Application', false, 'Mauvais identifiants');
    } elseif (!$u['active']) {
        $err = 'Ce compte est désactivé.';
        audit($login, 'connexion', 'Application', false, 'Compte désactivé');
    } else {
        session_regenerate_id(true);
        $_SESSION['uid'] = $u['id'];
        $_SESSION['tries'] = 0;
        audit($login, 'connexion', 'Application', true, 'Connexion réussie');
        // retour à la page demandée (ex. autorisation OAuth2) : chemin local uniquement
        $next = $_SESSION['after_login'] ?? '';
        unset($_SESSION['after_login']);
        redirect(preg_match('#^/(?!/)[^\s\\\\]*$#', $next) ? $next : 'index.php');
    }
}
page_start('Connexion');
?>
<form method="post" class="card narrow">
  <?= csrf() ?>
  <label for="login">Identifiant</label>
  <input id="login" name="login" required autofocus value="<?= e($_POST['login'] ?? '') ?>">
  <label for="password">Mot de passe</label>
  <input id="password" name="password" type="password" required>
  <?php if ($err): ?><p class="flash no"><?= e($err) ?></p><?php endif ?>
  <button class="btn">Se connecter</button>
  <p class="note">Comptes de test : amartin / Admin123! · bdiallo / Rh123! · cpetit / Dev123! · dnguyen / Invite123! (désactivé)</p>
</form>
<?php page_end();
