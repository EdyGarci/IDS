#!/usr/bin/env bash
# ATALAYA IDS - Cifrado del .env con OpenSSL AES-256-CBC
#   bash config/encrypt_config.sh cifrar    -> genera .env.enc
#   bash config/encrypt_config.sh descifrar -> recupera .env
# Tras cifrar, borra el plano de forma segura: shred -u config/.env
set -e
DIR="$(cd "$(dirname "$0")" && pwd)"
case "$1" in
  cifrar)
    openssl enc -aes-256-cbc -pbkdf2 -iter 200000 -salt -in "$DIR/.env" -out "$DIR/.env.enc"
    echo "[OK] Generado $DIR/.env.enc - guarda la frase de paso en lugar seguro." ;;
  descifrar)
    openssl enc -d -aes-256-cbc -pbkdf2 -iter 200000 -in "$DIR/.env.enc" -out "$DIR/.env"
    chmod 600 "$DIR/.env"; echo "[OK] Recuperado $DIR/.env" ;;
  *) echo "Uso: $0 {cifrar|descifrar}"; exit 1 ;;
esac
