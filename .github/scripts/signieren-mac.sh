#!/usr/bin/env bash
# Signiert das Mac-Programm mit der Developer ID von Connectics, erstellt das
# Image und lässt es von Apple notarisieren.
#
# Aufruf: signieren-mac.sh PROGRAMM.app IMAGE.dmg ENTITLEMENTS
# Umgebung (GitHub-Secrets, nur für diesen Schritt):
#   MACOS_P12_BASE64, MACOS_P12_PASSWORD   Zertifikat «Developer ID Application»
#   APPLE_API_KEY_P8                       Inhalt der Datei AuthKey_….p8
#   APPLE_API_KEY_ID, APPLE_API_ISSUER     Angaben zum API-Schlüssel
set -euo pipefail

app=$1
dmg=$2
entitlements=$3
name=$(basename "$app" .app)

for v in MACOS_P12_BASE64 MACOS_P12_PASSWORD APPLE_API_KEY_P8 APPLE_API_KEY_ID APPLE_API_ISSUER; do
  if [[ -z "${!v:-}" ]]; then
    echo "::error::Secret $v fehlt. Entweder alle fünf eintragen oder keines."
    exit 1
  fi
done

umask 077
tmp=$(mktemp -d)
keychain="$tmp/connectics.keychain-db"
alte_liste=()
while IFS= read -r k; do alte_liste+=("$k"); done \
  < <(security list-keychains -d user | sed -e 's/^ *"//' -e 's/"$//')
aufraeumen() {
  security list-keychains -d user -s "${alte_liste[@]}" || true
  security delete-keychain "$keychain" 2>/dev/null || true
  rm -rf "$tmp"
}
trap aufraeumen EXIT

# Zertifikat in einen eigenen Schlüsselbund, der danach gelöscht wird
kp=$(openssl rand -hex 24)
printf '%s' "$MACOS_P12_BASE64" | base64 -D > "$tmp/zertifikat.p12"
security create-keychain -p "$kp" "$keychain"
security set-keychain-settings -t 21600 "$keychain"
security unlock-keychain -p "$kp" "$keychain"
security import "$tmp/zertifikat.p12" -k "$keychain" -P "$MACOS_P12_PASSWORD" -T /usr/bin/codesign
rm "$tmp/zertifikat.p12"
security set-key-partition-list -S apple-tool:,apple:,codesign: -s -k "$kp" "$keychain" >/dev/null
security list-keychains -d user -s "$keychain" "${alte_liste[@]}"

identity=$(security find-identity -p codesigning "$keychain" \
  | awk '/"Developer ID Application: / { print $2; exit }')
if [[ -z "$identity" ]]; then
  echo "::error::Kein Zertifikat «Developer ID Application» in der p12-Datei. Falscher Typ oder ohne privaten Schlüssel exportiert."
  exit 1
fi

bash "$(dirname "$0")/sign-macos-app.sh" "$app" "$identity" "$entitlements"

rm -f "$dmg"
create-dmg --volname "$name" --icon "$name.app" 200 190 --hide-extension "$name.app" \
  --window-size 800 400 --app-drop-link 600 185 "$dmg" "$app"
codesign --force --timestamp --sign "$identity" "$dmg"

# Notarisieren. Bei Ablehnung das Protokoll von Apple zeigen.
printf '%s\n' "$APPLE_API_KEY_P8" > "$tmp/AuthKey.p8"
zugang=(--key "$tmp/AuthKey.p8" --key-id "$APPLE_API_KEY_ID" --issuer "$APPLE_API_ISSUER")
xcrun notarytool submit "$dmg" "${zugang[@]}" --wait --timeout 45m --output-format json \
  > "$tmp/ergebnis.json" || true
cat "$tmp/ergebnis.json"
status=$(plutil -extract status raw -o - "$tmp/ergebnis.json" 2>/dev/null || true)
if [[ "$status" != "Accepted" ]]; then
  id=$(plutil -extract id raw -o - "$tmp/ergebnis.json" 2>/dev/null || true)
  if [[ -n "$id" ]]; then xcrun notarytool log "$id" "${zugang[@]}" || true; fi
  echo "::error::Apple hat die Notarisierung nicht angenommen (Status: ${status:-unbekannt})."
  exit 1
fi
xcrun stapler staple "$dmg"
xcrun stapler validate "$dmg"
spctl --assess --type open --context context:primary-signature --verbose=2 "$dmg"
