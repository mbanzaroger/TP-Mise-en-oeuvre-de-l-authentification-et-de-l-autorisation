<?php
// =====================================================================
//  Application cliente de démonstration « Portail RBAC »
//  Démarre le flux OpenID Connect Authorization Code + PKCE.
//  (Dans la réalité, le client et le serveur d'autorisation sont deux
//   applications distinctes ; ici elles partagent le même site.)
// =====================================================================
require __DIR__ . '/../../inc/oauth.php';

if (isset($_GET['start'])) {
    $scopes = ['openid'];
    foreach (['profile', 'email', 'roles', 'api.read', 'api.admin'] as $s)
        if (!empty($_GET['s'][$s])) $scopes[] = $s;
    $verifier = b64u_enc(random_bytes(32));                       // secret PKCE, gardé par le client
    $flow = [
        'state'         => b64u_enc(random_bytes(16)),            // anti-CSRF du flux
        'nonce'         => b64u_enc(random_bytes(16)),            // anti-rejeu de l'id_token
        'code_verifier' => $verifier,
        'redirect_uri'  => public_base() . '/client/callback.php',
    ];
    $params = [
        'response_type'         => 'code',
        'client_id'             => 'portail-rbac',
        'redirect_uri'          => $flow['redirect_uri'],
        'scope'                 => implode(' ', $scopes),
        'state'                 => $flow['state'],
        'nonce'                 => $flow['nonce'],
        'code_challenge'        => b64u_enc(hash('sha256', $verifier, true)),
        'code_challenge_method' => 'S256',
    ];
    $flow['authorize_url'] = url('oidc/authorize.php') . '?' . http_build_query($params);
    $flow['params'] = $params;
    $_SESSION['oauth_client'] = $flow;
    redirect($flow['authorize_url']);
}

page_start('Portail RBAC – connexion OAuth2 / OpenID Connect', current_user());
?>
<div class="grid">
<form class="card" method="get">
  <h2>Se connecter avec le serveur d'autorisation</h2>
  <p>Le portail ne voit jamais votre mot de passe : il reçoit des jetons JWT signés.</p>
  <label>Autorisations demandées (scopes)</label>
  <div class="checks" style="flex-direction:column">
    <label><input type="checkbox" checked disabled> openid — vous identifier</label>
    <?php foreach (['profile' => 1, 'email' => 1, 'roles' => 1, 'api.read' => 1, 'api.admin' => 0] as $s => $on): ?>
    <label><input type="checkbox" name="s[<?= $s ?>]" value="1" <?= $on ? 'checked' : '' ?>> <?= e($s) ?> — <?= e(SCOPES[$s]) ?></label>
    <?php endforeach ?>
  </div>
  <button class="btn" name="start" value="1">Se connecter</button>
  <p class="note">Essayez avec amartin (administrateur), puis avec cpetit (développeur) et le scope api.admin coché.</p>
</form>
<div class="card">
  <h2>Le flux Authorization Code + PKCE</h2>
  <ol>
    <li><b>Portail → serveur d'autorisation</b> : redirection vers <code>/oidc/authorize.php</code> avec
        <code>client_id</code>, <code>scope</code>, <code>state</code>, <code>nonce</code> et le <code>code_challenge</code> PKCE.</li>
    <li><b>Utilisateur</b> : se connecte sur le serveur d'autorisation et donne son consentement.</li>
    <li><b>Serveur → portail</b> : redirection vers <code>/client/callback.php</code> avec un <b>code</b> à usage unique (60 s).</li>
    <li><b>Portail → <code>/oidc/token.php</code></b> (de serveur à serveur) : code + secret client + <code>code_verifier</code>.</li>
    <li><b>Réponse</b> : <code>access_token</code> (pour l'API) et <code>id_token</code> (identité, OpenID Connect).</li>
    <li><b>Portail → API</b> : <code>Authorization: Bearer &lt;access_token&gt;</code>. L'API vérifie signature, dates, émetteur, audience, scopes et droits RBAC.</li>
  </ol>
  <p class="note">Découverte : <a href="<?= e(url('.well-known/openid-configuration')) ?>">/.well-known/openid-configuration</a> ·
     clés publiques : <a href="<?= e(url('oidc/jwks.php')) ?>">/oidc/jwks.php</a></p>
</div>
</div>
<?php page_end();
