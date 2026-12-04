#!/bin/sh
# E2E konteynerinin giriş noktası. Root olarak başlar, geliştirme CA'sını tarayıcıların
# güven depolarına ekler, ardından testleri yetkisiz "pwuser" kullanıcısıyla çalıştırır.
# Sertifika hataları YOK SAYILMAZ: CA tanıtılmazsa testler bağlanamaz ve başarısız olur.
set -eu

CA=/sertifikalar/gelistirme-ca.crt
if [ ! -f "$CA" ]; then
  echo "Geliştirme CA'sı bulunamadı: $CA (proje kökünde: npm run kurulum)" >&2
  exit 1
fi

# WebKit (GnuTLS) ve sistem araçları: işletim sisteminin güven deposu
cp "$CA" /usr/local/share/ca-certificates/selcuk-sso-gelistirme-ca.crt
update-ca-certificates >/dev/null 2>&1

# Chromium: kullanıcının NSS veritabanı (~/.pki/nssdb)
# Firefox: testte kullanılan ayrı profilin NSS veritabanı
runuser -u pwuser -- sh -c '
  set -eu
  for db in "$HOME/.pki/nssdb" "$HOME/firefox-profil"; do
    mkdir -p "$db"
    [ -f "$db/cert9.db" ] || certutil -d "sql:$db" -N --empty-password
    certutil -d "sql:$db" -A -t "C,," -n "Selcuk SSO Gelistirme CA" -i /sertifikalar/gelistirme-ca.crt
  done
'

exec runuser -u pwuser -- env FIREFOX_PROFILI=/home/pwuser/firefox-profil npm test
