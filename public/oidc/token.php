<?php
// =====================================================================
//  Point de jeton : échange un code (ou un secret client) contre des JWT
//   - authorization_code : utilisateur + application (avec PKCE)
//   - client_credentials : service à service, sans utilisateur
// =====================================================================
define('API_MODE', true);
require __DIR__ . '/../../inc/oauth.php';
if ($_SERVER['REQUEST_METHOD'] !== 'POST') oauth_error(405, 'invalid_request', 'POST obligatoire');

$client = authenticate_client();
if (!$client) {
    audit('?', 'oauth_jeton', 'Serveur d\'autorisation', false, 'Authentification du client échouée');
    json_out(401, ['error' => 'invalid_client', 'error_description' => 'client inconnu ou secret incorrect'],
        ['WWW-Authenticate: Basic realm="oauth"']);
}
$grant = (string)($_POST['grant_type'] ?? '');
if (!str_contains($client['grant_types'], $grant) || $grant === '')
    oauth_error(400, 'unauthorized_client', "type d'autorisation non permis pour ce client : « $grant »");

$now = time();
$base = ['iss' => issuer(), 'iat' => $now, 'nbf' => $now, 'jti' => b64u_enc(random_bytes(12))];

if ($grant === 'authorization_code') {
    $code = (string)($_POST['code'] ?? '');
    $row = q('SELECT * FROM oauth_codes WHERE code_hash = ?', [hash('sha256', $code)])->fetch();
    // Usage unique : on le "consomme" de façon atomique
    $consumed = $row && q('UPDATE oauth_codes SET used = 1 WHERE code_hash = ? AND used = 0', [$row['code_hash']])->rowCount() === 1;
    $fail = match (true) {
        !$row                                              => 'code inconnu',
        !$consumed                                         => 'code déjà utilisé (rejeu refusé)',
        strtotime($row['expires_at']) < $now               => 'code expiré',
        $row['client_id'] !== $client['client_id']         => 'code émis pour un autre client',
        $row['redirect_uri'] !== ($_POST['redirect_uri'] ?? '') => 'redirect_uri différente',
        b64u_enc(hash('sha256', (string)($_POST['code_verifier'] ?? ''), true)) !== $row['code_challenge']
                                                           => 'PKCE : code_verifier incorrect',
        default => null,
    };
    if ($fail) {
        audit($client['client_id'], 'oauth_jeton', 'Serveur d\'autorisation', false, $fail);
        oauth_error(400, 'invalid_grant', $fail);
    }
    $u = q('SELECT * FROM users WHERE id = ? AND active = 1', [$row['user_id']])->fetch();
    if (!$u) oauth_error(400, 'invalid_grant', 'compte désactivé');
    $scopes = scope_list($row['scope']);
    $roles = user_roles((int)$u['id']);

    $access = $base + ['sub' => (string)$u['id'], 'aud' => [API_AUDIENCE], 'exp' => $now + ACCESS_TOKEN_TTL,
        'client_id' => $client['client_id'], 'scope' => implode(' ', $scopes), 'preferred_username' => $u['login']];
    if (in_array('roles', $scopes, true)) $access['roles'] = $roles;
    $resp = ['access_token' => jwt_sign($access), 'token_type' => 'Bearer',
             'expires_in' => ACCESS_TOKEN_TTL, 'scope' => implode(' ', $scopes)];

    if (in_array('openid', $scopes, true)) {          // OpenID Connect : jeton d'identité
        $id = $base + ['sub' => (string)$u['id'], 'aud' => $client['client_id'], 'exp' => $now + ID_TOKEN_TTL,
                       'auth_time' => $now, 'azp' => $client['client_id']];
        if ($row['nonce']) $id['nonce'] = $row['nonce'];
        if (in_array('profile', $scopes, true)) $id += ['name' => $u['full_name'], 'preferred_username' => $u['login']];
        if (in_array('email', $scopes, true))   $id += ['email' => $u['login'] . '@tp-rbac.local'];
        if (in_array('roles', $scopes, true))   $id['roles'] = $roles;
        $resp['id_token'] = jwt_sign($id);
    }
    audit($u['login'], 'oauth_jeton', $client['name'], true, 'Jetons émis (authorization_code) : ' . implode(' ', $scopes));
    json_out(200, $resp);
}

if ($grant === 'client_credentials') {
    $allowed = scope_list($client['scopes']);
    $asked = scope_list((string)($_POST['scope'] ?? ''));
    $scopes = $asked ? array_values(array_intersect($asked, $allowed)) : $allowed;
    if (!$scopes) oauth_error(400, 'invalid_scope', 'aucun scope autorisé pour ce client');
    $access = $base + ['sub' => $client['client_id'], 'aud' => [API_AUDIENCE], 'exp' => $now + ACCESS_TOKEN_TTL,
                       'client_id' => $client['client_id'], 'scope' => implode(' ', $scopes)];
    audit($client['client_id'], 'oauth_jeton', $client['name'], true, 'Jeton émis (client_credentials) : ' . implode(' ', $scopes));
    json_out(200, ['access_token' => jwt_sign($access), 'token_type' => 'Bearer',
                   'expires_in' => ACCESS_TOKEN_TTL, 'scope' => implode(' ', $scopes)]);
}
oauth_error(400, 'unsupported_grant_type', "« $grant » non pris en charge");
