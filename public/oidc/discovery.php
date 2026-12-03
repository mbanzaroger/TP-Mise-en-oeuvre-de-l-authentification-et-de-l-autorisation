<?php
// Découverte OpenID Connect : décrit ce serveur d'autorisation.
// Accessible aussi à l'adresse standard /.well-known/openid-configuration
define('API_MODE', true);
require __DIR__ . '/../../inc/oauth.php';
$b = public_base();
json_out(200, [
    'issuer'                                => issuer(),
    'authorization_endpoint'                => "$b/oidc/authorize.php",
    'token_endpoint'                        => "$b/oidc/token.php",
    'userinfo_endpoint'                     => "$b/oidc/userinfo.php",
    'jwks_uri'                              => "$b/oidc/jwks.php",
    'response_types_supported'              => ['code'],
    'grant_types_supported'                 => ['authorization_code', 'client_credentials'],
    'subject_types_supported'               => ['public'],
    'id_token_signing_alg_values_supported' => ['RS256'],
    'token_endpoint_auth_methods_supported' => ['client_secret_basic', 'client_secret_post'],
    'code_challenge_methods_supported'      => ['S256'],
    'scopes_supported'                      => array_keys(SCOPES),
    'claims_supported'                      => ['sub', 'iss', 'aud', 'exp', 'iat', 'nonce', 'name', 'preferred_username', 'email', 'roles'],
]);
