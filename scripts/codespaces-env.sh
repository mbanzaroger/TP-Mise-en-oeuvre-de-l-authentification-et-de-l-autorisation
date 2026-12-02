#!/bin/sh
# Prépare le fichier .env pour GitHub Codespaces : la redirection HTTP -> HTTPS
# doit viser l'adresse publique du port 8443, pas "localhost".
if [ -z "$CODESPACE_NAME" ]; then
  echo "Pas dans un Codespace : rien à faire (le site est sur https://localhost:8443)."
  exit 0
fi
URL="https://${CODESPACE_NAME}-8443.${GITHUB_CODESPACES_PORT_FORWARDING_DOMAIN:-app.github.dev}"
echo "HTTPS_URL=$URL" > .env
echo "Fichier .env écrit : HTTPS_URL=$URL"
echo "Relancez : docker compose up -d --build"
