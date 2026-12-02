#!/usr/bin/env bash
# =====================================================================
#  TP – Analyse et mise en œuvre de HTTPS
#  Analyse la connexion HTTPS de plusieurs sites :
#    - version TLS et suite de chiffrement négociées
#    - versions TLS acceptées / refusées par le serveur
#    - certificat : sujet, domaines couverts, clé, signature, expiration
#    - chaîne de confiance : certificat -> CA intermédiaire -> CA racine
#    - vérification de la chaîne par le magasin de confiance du système
#    - en-tête HSTS
#
#  Usage :
#    bash scripts/analyse-https.sh                         # google.com github.com cesi.fr
#    bash scripts/analyse-https.sh github.com localhost:8443
#  Le rapport est aussi écrit dans docs/analyse-https.md
# =====================================================================
set -u
HOSTS=("$@")
[ ${#HOSTS[@]} -eq 0 ] && HOSTS=(google.com github.com cesi.fr)
REPORT="${REPORT:-docs/analyse-https.md}"
TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT
mkdir -p "$(dirname "$REPORT")"

out() { echo "$*" | tee -a "$REPORT"; }
: > "$REPORT"
out "# Analyse des connexions HTTPS"
out ""
out "Date : $(date '+%d/%m/%Y %H:%M') — client : $(openssl version)"

for target in "${HOSTS[@]}"; do
  host=${target%%:*}; port=${target##*:}; [ "$port" = "$target" ] && port=443
  out ""; out "## $host"
  echo ">>> Analyse de $host:$port ..." >&2

  # --- Connexion : récupère la chaîne complète envoyée par le serveur
  if ! timeout 15 openssl s_client -connect "$host:$port" -servername "$host" -showcerts \
        </dev/null >"$TMP/conn.txt" 2>"$TMP/err.txt"; then
    grep -q "CONNECTED" "$TMP/conn.txt" || { out "Connexion impossible : $(head -1 "$TMP/err.txt")"; continue; }
  fi

  proto=$(grep -m1 -E "^\s*Protocol\s*:" "$TMP/conn.txt" | awk -F': ' '{print $2}')
  [ -z "$proto" ] && proto=$(grep -m1 -oE "TLSv1\.[0-3]" "$TMP/conn.txt")
  cipher=$(grep -m1 -E "^\s*Cipher\s*:" "$TMP/conn.txt" | awk -F': ' '{print $2}')
  [ -z "$cipher" ] && cipher=$(grep -m1 -oE "Cipher is [A-Z0-9_-]+" "$TMP/conn.txt" | cut -d' ' -f3)
  verify=$(grep -m1 "Verify return code" "$TMP/conn.txt" | sed 's/^ *//')

  out ""; out "### Connexion"
  out "| | |"; out "|---|---|"
  out "| Version TLS négociée | **$proto** |"
  out "| Suite de chiffrement | \`$cipher\` |"
  out "| Vérification de la chaîne | $verify |"

  # --- Versions TLS acceptées par le serveur
  # SECLEVEL=0 côté client : si TLS 1.0/1.1 échoue, c'est bien le SERVEUR qui refuse
  out ""; out "### Versions TLS acceptées par le serveur"
  out "| TLS 1.0 | TLS 1.1 | TLS 1.2 | TLS 1.3 |"; out "|---|---|---|---|"
  row="|"
  for v in tls1 tls1_1 tls1_2 tls1_3; do
    extra=""; [ "$v" = tls1 ] || [ "$v" = tls1_1 ] && extra="-cipher DEFAULT:@SECLEVEL=0"
    r=$(timeout 10 openssl s_client -connect "$host:$port" -servername "$host" -$v $extra </dev/null 2>&1)
    if echo "$r" | grep -qE "Cipher is [A-Z0-9]" ; then row="$row ✅ acceptée |"; else row="$row ❌ refusée |"; fi
  done
  out "$row"

  # --- Découpe la chaîne en un fichier par certificat
  rm -f "$TMP"/cert-*.pem
  awk -v d="$TMP" '/BEGIN CERTIFICATE/{n++; on=1} on{print > (d "/cert-" n ".pem")} /END CERTIFICATE/{on=0; close(d "/cert-" n ".pem")}' "$TMP/conn.txt"
  certs=$(ls "$TMP"/cert-*.pem 2>/dev/null | sort -V)
  if [ -z "$certs" ]; then out ""; out "Aucun certificat reçu."; continue; fi

  # --- Certificat du serveur (le premier de la chaîne)
  leaf=$(echo "$certs" | head -1)
  san=$(openssl x509 -in "$leaf" -noout -ext subjectAltName 2>/dev/null | tail -n +2 | sed 's/DNS://g; s/^ *//' | tr -d '\n')
  nsan=$(echo "$san" | tr ',' '\n' | grep -c .)
  key=$(openssl x509 -in "$leaf" -noout -text | grep -m1 "Public Key Algorithm" | awk -F': ' '{print $2}')
  bits=$(openssl x509 -in "$leaf" -noout -text | grep -m1 -oE "\(([0-9]+) bit\)" | tr -d '()')
  sig=$(openssl x509 -in "$leaf" -noout -text | grep -m1 "Signature Algorithm" | awk -F': ' '{print $2}')
  end=$(openssl x509 -in "$leaf" -noout -enddate | cut -d= -f2)
  start=$(openssl x509 -in "$leaf" -noout -startdate | cut -d= -f2)
  days=$(( ( $(date -d "$end" +%s) - $(date +%s) ) / 86400 ))
  total=$(( ( $(date -d "$end" +%s) - $(date -d "$start" +%s) ) / 86400 ))
  ocsp=$(openssl x509 -in "$leaf" -noout -ocsp_uri 2>/dev/null)
  if openssl x509 -in "$leaf" -noout -checkend 0 >/dev/null; then etat="valide"; else etat="**EXPIRÉ**"; fi

  out ""; out "### Certificat du serveur"
  out "| | |"; out "|---|---|"
  out "| Sujet | $(openssl x509 -in "$leaf" -noout -subject -nameopt oneline | cut -d= -f2- | sed 's/^ *//') |"
  out "| Émis par (CA) | $(openssl x509 -in "$leaf" -noout -issuer -nameopt oneline | cut -d= -f2- | sed 's/^ *//') |"
  out "| Domaines couverts (SAN) | $nsan : $(echo "$san" | cut -c1-160)$( [ ${#san} -gt 160 ] && echo '…') |"
  out "| Clé publique | $key $bits |"
  out "| Signature | $sig |"
  out "| Valide du | $(date -d "$start" '+%d/%m/%Y') |"
  out "| Expire le | $(date -d "$end" '+%d/%m/%Y') → **$days jours restants** ($etat, durée totale $total jours) |"
  out "| Empreinte SHA-256 | \`$(openssl x509 -in "$leaf" -noout -fingerprint -sha256 | cut -d= -f2 | cut -c1-47)…\` |"
  [ -n "$ocsp" ] && out "| Révocation (OCSP) | $ocsp |"

  # --- Chaîne de confiance
  out ""; out "### Chaîne de confiance"
  out "| Niveau | Certificat | Émis par | Expire le | Type |"; out "|---|---|---|---|---|"
  i=0
  for c in $certs; do
    subj=$(openssl x509 -in "$c" -noout -subject -nameopt oneline | sed 's/.*CN *= *//; s/,.*//')
    iss=$(openssl x509 -in "$c" -noout -issuer -nameopt oneline | sed 's/.*CN *= *//; s/,.*//')
    exp=$(date -d "$(openssl x509 -in "$c" -noout -enddate | cut -d= -f2)" '+%d/%m/%Y')
    if [ $i -eq 0 ] && [ "$subj" = "$iss" ]; then t="Certificat AUTO-SIGNÉ : aucune CA ne le garantit"
    elif [ $i -eq 0 ]; then t="Certificat du serveur (feuille)"
    elif [ "$subj" = "$iss" ]; then t="CA racine (auto-signée)"
    else t="CA intermédiaire"; fi
    out "| $i | $subj | $iss | $exp | $t |"
    i=$((i+1))
  done
  # La racine n'est en général PAS envoyée : on la cherche dans le magasin du système
  lastiss=$(openssl x509 -in "$(echo "$certs" | tail -1)" -noout -issuer -nameopt oneline | sed 's/.*CN *= *//; s/,.*//')
  lastsub=$(openssl x509 -in "$(echo "$certs" | tail -1)" -noout -subject -nameopt oneline | sed 's/.*CN *= *//; s/,.*//')
  if [ "$lastiss" != "$lastsub" ]; then
    out "| $i | $lastiss | $lastiss | — | CA racine (dans le magasin de confiance du système, non envoyée par le serveur) |"
  fi

  # Vérification indépendante : feuille + intermédiaires contre les racines du système
  : > "$TMP/inter.pem"
  for c in $(echo "$certs" | tail -n +2); do cat "$c" >> "$TMP/inter.pem"; done
  untrusted=(); [ -s "$TMP/inter.pem" ] && untrusted=(-untrusted "$TMP/inter.pem")
  vout=$(openssl verify "${untrusted[@]}" "$leaf" 2>&1 </dev/null)
  if echo "$vout" | grep -q ": OK$"; then res="OK : chaîne valide jusqu'à une CA racine de confiance"
  else res="ÉCHEC : $(echo "$vout" | grep -m1 -oE "error [0-9]+ at [0-9]+ depth lookup: .*")"; fi
  out ""; out "**Vérification \`openssl verify\` :** $res"

  # --- HSTS
  hsts=$(timeout 10 curl -skI --max-time 10 "https://$host:$port/" 2>/dev/null | grep -i "^strict-transport-security" | cut -d: -f2- | tr -d '\r' | sed 's/^ *//')
  out ""; out "**HSTS :** ${hsts:-absent}"
done

out ""; out "---"; out "Rapport généré par \`scripts/analyse-https.sh\`."
echo "" >&2; echo "Rapport écrit dans $REPORT" >&2
