#!/usr/bin/env bash
# =====================================================================
#  TP – JWT et OAuth2 : démonstration en ligne de commande
#  Flux Client Credentials (service à service) puis attaques sur les JWT.
#  Usage : bash scripts/oauth-demo.sh [URL]     (défaut : https://localhost:8443)
# =====================================================================
set -uo pipefail
B=${1:-https://localhost:8443}
C=(curl -sk --max-time 10)
say() { printf '\n\033[1;34m==> %s\033[0m\n' "$*"; }
json() { python3 -c "import json,sys
try: d=json.load(sys.stdin)
except Exception: print('(réponse non JSON)'); sys.exit()
print(json.dumps(d,indent=2,ensure_ascii=False) if '$1'=='' else d.get('$1'))"; }
b64d() { local s=${1//-/+}; s=${s//_//}; while [ $(( ${#s} % 4 )) -ne 0 ]; do s="$s="; done; echo "$s" | base64 -d 2>/dev/null; }
b64e() { base64 -w0 | tr '+/' '-_' | tr -d '='; }
call() { local code; code=$("${C[@]}" -o /tmp/oauth-resp.json -w '%{http_code}' "$@"); printf 'HTTP %s  ' "$code"; json error_description < /tmp/oauth-resp.json 2>/dev/null | sed 's/^None$/OK/'; }

say "1. Découverte OpenID Connect"
"${C[@]}" "$B/.well-known/openid-configuration" | json

say "2. Clés publiques (JWKS)"
"${C[@]}" "$B/oidc/jwks.php" | python3 -c "import json,sys;[print(' ',k['kid'],k['kty'],k['alg'],'n='+k['n'][:32]+'…') for k in json.load(sys.stdin)['keys']]"

say "3. Client Credentials : service-commandes obtient un jeton"
printf 'mauvais secret : '; call -u service-commandes:faux -d grant_type=client_credentials "$B/oidc/token.php"
TOK=$("${C[@]}" -u service-commandes:commandes-secret -d grant_type=client_credentials "$B/oidc/token.php" | json access_token)
[ -z "$TOK" ] || [ "$TOK" = None ] && { echo "Impossible d'obtenir un jeton : le site tourne-t-il sur $B ?"; exit 1; }
IFS=. read -r H P S <<< "$TOK"
echo "access_token : ${TOK:0:60}…"
echo "--- en-tête";        b64d "$H" | python3 -m json.tool
echo "--- charge utile";   b64d "$P" | python3 -m json.tool

say "4. Appels à l'API avec le jeton"
printf '%-36s' "GET  /api/me.php";        call -H "Authorization: Bearer $TOK" "$B/api/me.php"
printf '%-36s' "GET  /api/resources.php (api.read)"; call -H "Authorization: Bearer $TOK" "$B/api/resources.php"
printf '%-36s' "GET  /api/users.php (api.admin)";    call -H "Authorization: Bearer $TOK" "$B/api/users.php"
printf '%-36s' "POST /api/paiement.php";  call -H "Authorization: Bearer $TOK" -d montant=42.50 "$B/api/paiement.php"

say "5. Attaques : l'API doit tout refuser (401)"
P2=$(b64d "$P" | python3 -c "import json,sys;d=json.load(sys.stdin);d['scope']+=' api.admin';print(json.dumps(d))" | b64e)
NONE=$(printf '{"alg":"none","typ":"JWT"}' | b64e)
printf '%-36s' "sans jeton";                    call "$B/api/me.php"
printf '%-36s' "jeton tronqué";                 call -H "Authorization: Bearer $H.$P" "$B/api/me.php"
printf '%-36s' "scope ajouté (sans re-signer)"; call -H "Authorization: Bearer $H.$P2.$S" "$B/api/users.php"
printf '%-36s' "alg: none";                     call -H "Authorization: Bearer $NONE.$P2." "$B/api/users.php"
printf '%-36s' "signature d'un autre jeton";    call -H "Authorization: Bearer $H.$P2.$(echo "$TOK" | rev | cut -c1-86 | rev)" "$B/api/me.php"

cat <<TXT

Flux avec un utilisateur (Authorization Code + PKCE + OpenID Connect) :
ouvrez le site, menu « OAuth2 / OIDC », puis « Outil JWT » pour les attaques.
TXT
