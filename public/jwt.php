<?php
// =====================================================================
//  Outil JWT : décoder, vérifier, et rejouer les attaques classiques
//  pour constater que l'API les refuse.
// =====================================================================
require __DIR__ . '/../inc/oauth.php';
$u = require_login();

$token = trim((string)($_POST['token'] ?? $_SESSION['last_tokens']['access_token'] ?? ''));
$aud = in_array($_POST['aud'] ?? '', [API_AUDIENCE, 'portail-rbac'], true) ? $_POST['aud'] : API_AUDIENCE;
$action = $_POST['action'] ?? 'verifier';
$note = '';
$p = $token ? jwt_parts($token) : null;

if ($p && $action !== 'verifier') {
    [$h64, $c64, $s64] = $p['raw'];
    switch ($action) {
        case 'modifier':        // charge utile modifiée, signature d'origine conservée
            $new = json_decode((string)($_POST['payload'] ?? ''), true);
            if (is_array($new)) { $token = "$h64." . b64u_enc(json_encode($new, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE)) . ".$s64";
                $note = 'Charge utile modifiée, signature d\'origine conservée : l\'attaquant n\'a pas la clé privée pour re-signer.'; }
            else $note = 'JSON invalide.';
            break;
        case 'none':            // attaque « alg: none » : jeton sans signature
            $token = b64u_enc(json_encode(['alg' => 'none', 'typ' => 'JWT'])) . ".$c64.";
            $note = 'En-tête remplacé par {"alg":"none"} et signature supprimée.';
            break;
        case 'hs256':           // confusion d'algorithme : HMAC signé avec la clé PUBLIQUE
            $pub = signing_key()['public_pem'];
            $h = b64u_enc(json_encode(['alg' => 'HS256', 'typ' => 'JWT', 'kid' => $p['header']['kid'] ?? '']));
            $token = "$h.$c64." . b64u_enc(hash_hmac('sha256', "$h.$c64", $pub, true));
            $note = 'Jeton re-signé en HS256 avec la clé publique (connue de tous) comme secret HMAC.';
            break;
        case 'expire':          // jeton authentique mais expiré
            $c = $p['claims']; $c['iat'] = $c['nbf'] = time() - 3600; $c['exp'] = time() - 1800;
            $token = jwt_sign($c);
            $note = 'Jeton correctement signé par le serveur, mais expiré depuis 30 minutes.';
            break;
    }
}
$api = null;
if ($token && $action !== 'verifier') $api = internal_call('GET', '/api/me.php', ['Authorization: Bearer ' . $token]);
if ($token && ($_POST['action'] ?? '') === 'verifier' && isset($_POST['appeler']))
    $api = internal_call('GET', '/api/me.php', ['Authorization: Bearer ' . $token]);
$p2 = $token ? jwt_parts($token) : null;

page_start('Outil JWT', $u);
?>
<div class="grid">
<form method="post" class="card"><?= csrf() ?>
  <h2>Jeton</h2>
  <label for="token">JWT (en-tête.charge.signature)</label>
  <textarea id="token" name="token" rows="7" style="width:100%;font-family:monospace;font-size:13px"><?= e($token) ?></textarea>
  <label for="aud">Audience attendue</label>
  <select id="aud" name="aud">
    <option value="<?= API_AUDIENCE ?>" <?= $aud === API_AUDIENCE ? 'selected' : '' ?>><?= API_AUDIENCE ?> (API)</option>
    <option value="portail-rbac" <?= $aud === 'portail-rbac' ? 'selected' : '' ?>>portail-rbac (id_token)</option>
  </select>
  <div class="row">
    <button class="btn" name="action" value="verifier">Décoder et vérifier</button>
    <button class="btn ghost" name="action" value="verifier" onclick="this.form.appeler.value=1">… et appeler l'API</button>
    <input type="hidden" name="appeler" value="">
  </div>
  <?php if (!$token): ?><p class="note">Aucun jeton : passez d'abord par <a href="<?= e(url('client/index.php')) ?>">OAuth2 / OIDC</a>.</p><?php endif ?>

  <?php if ($p): ?>
  <h2 style="margin-top:20px">Tester une attaque</h2>
  <label for="payload">Charge utile à falsifier (ex. ajouter "api.admin" au scope)</label>
  <textarea id="payload" name="payload" rows="8" style="width:100%;font-family:monospace;font-size:13px"><?= pretty($p['claims']) ?></textarea>
  <div class="row">
    <button class="btn ghost" name="action" value="modifier">Modifier sans re-signer</button>
    <button class="btn ghost" name="action" value="none">alg : none</button>
    <button class="btn ghost" name="action" value="hs256">Confusion RS256 → HS256</button>
    <button class="btn ghost" name="action" value="expire">Jeton expiré</button>
  </div>
  <?php endif ?>
</form>
<div>
  <?php if ($note): ?><p class="flash no"><?= e($note) ?></p><?php endif ?>
  <?php if ($p2): ?><?= jwt_card('Résultat de la vérification', $token, $aud) ?><?php elseif ($token): ?><p class="flash no">Jeton mal formé.</p><?php endif ?>
  <?php if ($api): ?><div class="card"><h2>GET /api/me.php → <span class="<?= $api[0] < 300 ? 'yes' : 'no' ?>">HTTP <?= (int)$api[0] ?></span></h2><pre><?= pretty($api[1]) ?></pre></div><?php endif ?>
</div>
</div>
<?php page_end();
