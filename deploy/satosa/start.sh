#!/bin/sh
set -eu

DST=/etc/satosa
KEYS_DIR=/opt/satosa/keys

rm -rf "$DST"
mkdir -p "$DST"
cp -r /opt/satosa/configs/. "$DST"/
find "$DST" -type f -name '*.yaml' | while read -r f; do
  envsubst '$SATOSA_BASE_URL $SATOSA_STATE_ENCRYPTION_KEY $OIDC_DB_URI $OIDC_TOKEN_ENCRYPTION_PASSWORD $CUID_ACCESS_TOKEN $PERUN_API_URL $PERUN_API_USER $PERUN_API_PASSWORD $PERUN_VO_ID' \
    < "$f" > "$f.tmp" && mv "$f.tmp" "$f"
done

for name in backend frontend; do
  if [ ! -f "$KEYS_DIR/$name.key" ] || [ ! -f "$KEYS_DIR/$name.crt" ]; then
    echo "Gerando par de chaves autoassinado: $name"
    openssl req -x509 -newkey rsa:3072 -nodes -days 3650 -sha256 -subj "/CN=satosa-$name" \
      -keyout "$KEYS_DIR/$name.key" -out "$KEYS_DIR/$name.crt" 2>/dev/null
  fi
  cp "$KEYS_DIR/$name.key" "$KEYS_DIR/$name.crt" "$DST"/
done

mkdir -p "$DST/metadata"
cp /opt/satosa/metadata/*.xml "$DST/metadata/" 2>/dev/null || true
if [ ! -f "$DST/metadata/perun-sp-metadata.xml" ]; then
  echo "AVISO: deploy/satosa/metadata/perun-sp-metadata.xml não encontrado;" \
       "usando metadados vazios (o IdP SAML não aceitará nenhum SP)." >&2
  echo '<md:EntitiesDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata"/>' \
    > "$DST/metadata/perun-sp-metadata.xml"
fi
# Mapas de atributos: só os de SATOSA/configs/attributemaps (saml_uri.py estende o padrão do pysaml2
# com o sourceIdPEntityID do Perun). Com attribute_map_dir o pysaml2 carrega apenas esse diretório
# e o filtro do frontend usa só o primeiro mapa uri; copiar os mapas padrão junto faria o
# sourceIdPEntityID ser descartado.

# CAs extras (SATOSA/configs/certs/*.pem), por exemplo o certificado autoassinado do Perun enquanto
# ele não usa o certificado real. Os plugins usam requests, que só lê o bundle do certifi.
if ls "$DST"/certs/*.pem >/dev/null 2>&1; then
  CA_BUNDLE=/tmp/ca-bundle.pem
  cat "$(python -c 'import certifi; print(certifi.where())')" "$DST"/certs/*.pem > "$CA_BUNDLE"
  export REQUESTS_CA_BUNDLE="$CA_BUNDLE" SSL_CERT_FILE="$CA_BUNDLE"
fi

satosa-oidc-frontend-db --db-uri "$OIDC_DB_URI" migrate

cd "$DST"
exec gunicorn satosa.wsgi:app --bind 0.0.0.0:8000 --workers 1 \
  --access-logfile - --error-logfile -
