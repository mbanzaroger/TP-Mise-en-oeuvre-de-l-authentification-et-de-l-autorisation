<?php
// =====================================================================
//  Retour du serveur d'autorisation : vérifications, échange du code,
//  validation des jetons, appels à l'API. Chaque étape est affichée.
// =====================================================================
require __DIR__ . '/../../inc/oauth.php';
$flow = $_SESSION['oauth_client'] ?? null;
unset($_SESSION['oauth_client']);                // le "state" ne sert qu'une fois
page_start('Portail RBAC – résultat du flux OAuth2 / OIDC', current_user());

$stop = function (string $msg) { echo '<div class="verdict no"><b>FLUX INTERROMPU</b><p>' . e($msg)
    . '</p></div><p><a class="btn" href="' . e(url('client/index.php')) . '">Recommencer</a></p>'; page_end(); exit; };

if (!$flow) $stop('Aucune demande en cours (state absent) : le portail refuse un retour qu\'il n\'a pas demandé.');
if (isset($_GET['error'])) $stop('Le serveur d\'autorisation a répondu : ' . $_GET['error'] . ' — ' . ($_GET['error_description'] ?? ''));
if (!hash_equals($flow['state'], (string)($_GET['state'] ?? ''))) $stop('state différent : possible attaque CSRF, flux rejeté.');
if (($_GET['iss'] ?? '') !== issuer()) $stop('iss différent : réponse d\'un autre serveur d\'autorisation, rejetée.');
$code = (string)($_GET['code'] ?? '');

// Échange du code (serveur à serveur, authentification du client par secret)
$secret = getenv('PORTAIL_CLIENT_SECRET') ?: 'portail-secret';
$auth = 'Authorization: Basic ' . base64_encode(rawurlencode('portail-rbac') . ':' . rawurlencode($secret));
$form = ['grant_type' => 'authorization_code', 'code' => $code,
         'redirect_uri' => $flow['redirect_uri'], 'code_verifier' => $flow['code_verifier']];
[$st, $tok] = internal_call('POST', '/oidc/token.php', [$auth], $form);
[$st2, $replay] = internal_call('POST', '/oidc/token.php', [$auth], $form);      // rejeu du même code
if ($st !== 200 || !is_array($tok)) $stop("Échec de l'échange du code (HTTP $st) : " . pretty($tok));

// Validation de l'id_token par le client : signature, audience = client, nonce
[$idc, $iderr] = jwt_verify($tok['id_token'] ?? '', 'portail-rbac');
$nonceOk = $idc && hash_equals($flow['nonce'], (string)($idc['nonce'] ?? ''));
$_SESSION['last_tokens'] = ['access_token' => $tok['access_token'], 'id_token' => $tok['id_token'] ?? null];

$bearer = 'Authorization: Bearer ' . $tok['access_token'];
$calls = [
    'GET /oidc/userinfo.php'   => internal_call('GET', '/oidc/userinfo.php', [$bearer]),
    'GET /api/me.php'          => internal_call('GET', '/api/me.php', [$bearer]),
    'GET /api/resources.php'   => internal_call('GET', '/api/resources.php', [$bearer]),
    'GET /api/users.php'       => internal_call('GET', '/api/users.php', [$bearer]),
    'GET /api/users.php avec l\'id_token (mauvais jeton)' => internal_call('GET', '/api/users.php', ['Authorization: Bearer ' . ($tok['id_token'] ?? '')]),
    'GET /api/me.php sans jeton' => internal_call('GET', '/api/me.php'),
];
?>
<div class="verdict ok"><b>CONNECTÉ VIA OPENID CONNECT</b>
  <p><?= e($idc['name'] ?? $idc['preferred_username'] ?? ('sujet ' . ($idc['sub'] ?? '?'))) ?> · scopes accordés : <?= e($tok['scope']) ?></p></div>

<div class="card"><h2>1. Demande d'autorisation envoyée</h2><pre><?= pretty($flow['params']) ?></pre>
<p class="note">code_verifier PKCE (gardé secret par le portail) : <code><?= e($flow['code_verifier']) ?></code><br>
code_challenge = BASE64URL(SHA-256(code_verifier))</p></div>

<div class="card"><h2>2. Retour avec le code</h2>
<p>code : <code><?= e(substr($code, 0, 12)) ?>…</code> · state vérifié ✓ · iss vérifié ✓</p></div>

<div class="card"><h2>3. Échange du code contre les jetons (POST /oidc/token.php)</h2>
<pre><?= pretty(['HTTP' => $st] + array_map(fn($v) => is_string($v) && strlen($v) > 60 ? substr($v, 0, 40) . '…' : $v, $tok)) ?></pre>
<p>Rejeu du même code : <b>HTTP <?= (int)$st2 ?></b> — <?= pretty($replay['error_description'] ?? $replay) ?></p></div>

<?= jwt_card('4. access_token (destiné à l\'API, aud = ' . API_AUDIENCE . ')', $tok['access_token'], API_AUDIENCE) ?>
<?php if (!empty($tok['id_token'])): ?>
<?= jwt_card('5. id_token (destiné au portail, aud = portail-rbac)', $tok['id_token'], 'portail-rbac') ?>
<p class="flash<?= $nonceOk ? '' : ' no' ?>">nonce de l'id_token <?= $nonceOk ? 'identique à celui envoyé ✓' : 'différent ✗' ?></p>
<?php endif ?>

<div class="card"><h2>6. Appels à l'API avec le jeton</h2>
<?php foreach ($calls as $label => [$s, $b]): ?>
  <h3><?= e($label) ?> → <span class="<?= $s < 300 ? 'yes' : 'no' ?>">HTTP <?= (int)$s ?></span></h3>
  <pre><?= pretty($b) ?></pre>
<?php endforeach ?></div>
<p class="row"><a class="btn" href="<?= e(url('jwt.php')) ?>">Manipuler ces jetons dans l'outil JWT</a>
<a class="btn ghost" href="<?= e(url('client/index.php')) ?>">Recommencer</a></p>
<?php page_end();
