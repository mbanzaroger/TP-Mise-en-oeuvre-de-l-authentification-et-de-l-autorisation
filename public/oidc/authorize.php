<?php
// =====================================================================
//  Point d'autorisation (Authorization Code + PKCE)
//  1. vérifie le client et l'adresse de retour (jamais de redirection vers
//     une adresse non enregistrée)
//  2. exige que l'utilisateur soit connecté
//  3. demande son consentement
//  4. renvoie un code à usage unique vers l'application cliente
// =====================================================================
require __DIR__ . '/../../inc/oauth.php';
$p = $_SERVER['REQUEST_METHOD'] === 'POST' ? $_POST : $_GET;
$get = fn(string $k) => is_string($p[$k] ?? null) ? $p[$k] : '';

// --- 1. Client et adresse de retour : en cas d'erreur, on AFFICHE, on ne redirige pas
$client = oauth_client($get('client_id'));
$ru = $get('redirect_uri');
$parts = parse_url($ru) ?: [];
$host = $_SERVER['HTTP_X_FORWARDED_HOST'] ?? $_SERVER['HTTP_HOST'] ?? '';
$okRedirect = $client
    && str_contains($client['grant_types'], 'authorization_code')
    && ($parts['scheme'] ?? '') === 'https'
    && strcasecmp(($parts['host'] ?? '') . (isset($parts['port']) ? ':' . $parts['port'] : ''), $host) === 0
    && in_array(substr($parts['path'] ?? '', strlen(BASE)), explode(' ', $client['redirect_paths']), true)
    && empty($parts['fragment']);
if (!$okRedirect) {
    http_response_code(400);
    page_start('Demande d\'autorisation refusée', current_user());
    echo '<div class="verdict no"><b>REQUÊTE INVALIDE</b><p>Client inconnu ou adresse de retour non enregistrée : '
       . 'le serveur refuse de rediriger (protection contre le vol de code).</p></div>';
    page_end(); exit;
}

// Les autres erreurs sont renvoyées au client, avec son "state"
$back = function (array $params) use ($ru, $get): never {
    $params += ['state' => $get('state'), 'iss' => issuer()];
    header('Location: ' . $ru . (str_contains($ru, '?') ? '&' : '?') . http_build_query($params));
    exit;
};
if ($get('response_type') !== 'code') $back(['error' => 'unsupported_response_type']);
if ($get('code_challenge_method') !== 'S256' || !preg_match('/^[A-Za-z0-9_-]{43}$/', $get('code_challenge')))
    $back(['error' => 'invalid_request', 'error_description' => 'PKCE S256 obligatoire']);
$allowed = scope_list($client['scopes']);
$scopes = array_values(array_intersect(scope_list($get('scope')), $allowed, array_keys(SCOPES)));
if (!$scopes) $back(['error' => 'invalid_scope']);

// --- 2. Utilisateur connecté (sinon : page de connexion, puis retour ici)
$u = require_login();

// --- 3. Consentement
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (($_POST['decision'] ?? '') !== 'accepter') {
        audit($u['login'], 'oauth_consentement', $client['name'], false, 'Consentement refusé');
        $back(['error' => 'access_denied', 'error_description' => 'l\'utilisateur a refusé']);
    }
    // --- 4. Code à usage unique (seul son empreinte est stockée)
    $code = b64u_enc(random_bytes(32));
    q('INSERT INTO oauth_codes (code_hash, client_id, user_id, redirect_uri, scope, nonce, code_challenge, expires_at)
       VALUES (?,?,?,?,?,?,?, NOW() + INTERVAL ' . CODE_TTL . ' SECOND)',
      [hash('sha256', $code), $client['client_id'], $u['id'], $ru, implode(' ', $scopes),
       $get('nonce') ?: null, $get('code_challenge')]);
    audit($u['login'], 'oauth_consentement', $client['name'], true, 'Code émis pour : ' . implode(' ', $scopes));
    $back(['code' => $code]);
}

page_start('Autoriser une application', $u);
?>
<div class="card narrow">
  <h2><?= e($client['name']) ?></h2>
  <p>souhaite accéder à votre compte <b><?= e($u['login']) ?></b> pour :</p>
  <ul><?php foreach ($scopes as $s): ?><li><?= e(SCOPES[$s]) ?> <code class="note"><?= e($s) ?></code></li><?php endforeach ?></ul>
  <p class="note">Retour vers : <code><?= e($ru) ?></code></p>
  <form method="post" class="row"><?= csrf() ?>
    <?php foreach (['response_type','client_id','redirect_uri','scope','state','nonce','code_challenge','code_challenge_method'] as $k): ?>
      <input type="hidden" name="<?= $k ?>" value="<?= e($get($k)) ?>">
    <?php endforeach ?>
    <button class="btn" name="decision" value="accepter">Autoriser</button>
    <button class="btn ghost" name="decision" value="refuser">Refuser</button>
  </form>
</div>
<?php page_end();
