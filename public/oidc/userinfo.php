<?php
// UserInfo (OpenID Connect) : informations sur l'utilisateur du jeton d'accès
define('API_MODE', true);
require __DIR__ . '/../../inc/oauth.php';
$c = require_bearer(['openid']);
$u = ctype_digit((string)$c['sub']) ? q('SELECT * FROM users WHERE id = ?', [$c['sub']])->fetch() : null;
if (!$u) json_out(404, ['error' => 'not_found', 'error_description' => 'pas d\'utilisateur pour ce jeton']);
$s = scope_list($c['scope']);
$info = ['sub' => (string)$u['id']];
if (in_array('profile', $s, true)) $info += ['name' => $u['full_name'], 'preferred_username' => $u['login']];
if (in_array('email', $s, true))   $info += ['email' => $u['login'] . '@tp-rbac.local'];
if (in_array('roles', $s, true))   $info['roles'] = user_roles((int)$u['id']);
json_out(200, $info);
