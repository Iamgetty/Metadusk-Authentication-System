#!/usr/bin/env bash
set -euo pipefail

readonly KEY_ID_PARAMETER='/metadusk/dii/production/mas-authorization/response-key-id'
readonly ALGORITHM_PARAMETER='/metadusk/dii/production/mas-authorization/response-key-algorithm'
readonly PUBLIC_KEY_PARAMETER='/metadusk/dii/production/mas-authorization/response-public-key-pem'

fail() {
  printf 'DII response-key installation failed: %s\n' "$1" >&2
  exit 1
}

[[ "$#" -eq 2 ]] || fail 'usage: install-dii-mas-response-public-key.sh ABSOLUTE_TARGET_PATH EXPECTED_SIGNATURE_KEY_ID'
[[ "$EUID" -eq 0 ]] || fail 'run as root so the trust file has protected ownership'
[[ "$1" == /* ]] || fail 'target path must be absolute'
[[ "$2" =~ ^[A-Za-z0-9._:-]{1,128}$ ]] || fail 'expected signature key ID is invalid'
command -v aws >/dev/null 2>&1 || fail 'AWS CLI is required'
command -v openssl >/dev/null 2>&1 || fail 'OpenSSL is required'
command -v realpath >/dev/null 2>&1 || fail 'realpath is required'
command -v stat >/dev/null 2>&1 || fail 'stat is required'
[[ -n "${AWS_REGION:-}" ]] || fail 'AWS_REGION must be explicitly configured'

target="$1"
target_dir="$(dirname -- "$target")"
target_name="$(basename -- "$target")"
[[ -d "$target_dir" ]] || fail 'target directory must already exist'
[[ ! -L "$target_dir" ]] || fail 'target directory must not be a symbolic link'
target_dir="$(realpath -e -- "$target_dir")"
dir_uid="$(stat -c '%u' -- "$target_dir")"
dir_mode="$(stat -c '%a' -- "$target_dir")"
[[ "$dir_uid" == '0' ]] || fail 'target directory must be owned by root'
(( (8#$dir_mode & 0022) == 0 )) || fail 'target directory must not be group- or world-writable'
target="$target_dir/$target_name"
[[ ! -L "$target" ]] || fail 'target file must not be a symbolic link'

actual_key_id="$(aws ssm get-parameter --name "$KEY_ID_PARAMETER" --query 'Parameter.Value' --output text)"
actual_algorithm="$(aws ssm get-parameter --name "$ALGORITHM_PARAMETER" --query 'Parameter.Value' --output text)"
[[ "$actual_key_id" == "$2" ]] || fail 'SSM signature key ID does not match the explicitly expected key ID'
[[ "$actual_algorithm" == 'ED25519_SHA_512' ]] || fail 'SSM signing algorithm is not ED25519_SHA_512'

public_key="$(aws ssm get-parameter --name "$PUBLIC_KEY_PARAMETER" --query 'Parameter.Value' --output text)"
[[ "$public_key" == '-----BEGIN PUBLIC KEY-----'* ]] || fail 'SSM value is not a PEM public key'

tmp="$(mktemp "$target_dir/.dii-response-public-key.XXXXXX")"
trap 'rm -f -- "$tmp"' EXIT
printf '%s\n' "$public_key" > "$tmp"
openssl pkey -pubin -in "$tmp" -noout >/dev/null 2>&1 || fail 'public key PEM is invalid'
openssl pkey -pubin -in "$tmp" -text -noout 2>/dev/null | grep -qi 'ED25519' || fail 'public key is not Ed25519'
chown root:root "$tmp"
chmod 0644 "$tmp"
mv -f -- "$tmp" "$target"
trap - EXIT
printf 'Installed verified DII Ed25519 response public key at %s (key ID %s).\n' "$target" "$actual_key_id"
