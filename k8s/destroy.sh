#!/usr/bin/env bash
# Supprime le cluster du TP (et tout ce qu'il contient)
k3d cluster delete tp-certs && rm -f "$(dirname "$0")/tp-root-ca.crt"
