#!/usr/bin/env bash
set -euo pipefail

domain="${1:-}"
out_dir="${2:-}"

if [[ -z "${domain}" ]]; then
  echo "usage: $0 <domain> [out_dir]" >&2
  exit 2
fi

if [[ -z "${out_dir}" ]]; then
  out_dir="cert-${domain}"
fi

mkdir -p "${out_dir}"

# ECDSA P-256 by default: a QUIC server signs once per full handshake, and a
# P-256 signature costs about 1/30 of an RSA-2048 one. KEY_TYPE=rsa for peers
# that cannot verify ECDSA.
key_type="${KEY_TYPE:-ecdsa}"
genkey() {
  case "${key_type}" in
    ecdsa) openssl ecparam -name prime256v1 -genkey -noout -out "$1" ;;
    rsa) openssl genrsa -out "$1" 2048 ;;
    *) echo "unknown KEY_TYPE ${key_type} (ecdsa|rsa)" >&2; exit 2 ;;
  esac
}

ca_key="${out_dir}/ca.key"
ca_crt="${out_dir}/ca.crt"
server_key="${out_dir}/server.key"
server_csr="${out_dir}/server.csr"
server_ext="${out_dir}/server.ext"
server_crt="${out_dir}/server.crt"

genkey "${ca_key}"
openssl req -x509 -new -key "${ca_key}" -sha256 -days 3650 -subj "/CN=leaf-quic-ca" -out "${ca_crt}"

genkey "${server_key}"
openssl req -new -key "${server_key}" -subj "/CN=${domain}" -out "${server_csr}"

# keyEncipherment only applies to RSA key transport.
key_usage_extra=""
[[ "${key_type}" == rsa ]] && key_usage_extra=",keyEncipherment"

cat > "${server_ext}" <<EOF
basicConstraints=CA:FALSE
keyUsage=digitalSignature${key_usage_extra}
extendedKeyUsage=serverAuth
subjectAltName=DNS:${domain}
EOF

openssl x509 -req -in "${server_csr}" -CA "${ca_crt}" -CAkey "${ca_key}" -CAcreateserial \
  -out "${server_crt}" -days 825 -sha256 -extfile "${server_ext}"

rm -f "${server_csr}" "${server_ext}" "${out_dir}/ca.srl"

echo "generated:"
echo "  ${ca_crt}"
echo "  ${server_crt}"
echo "  ${server_key}"
echo
echo "server inbound:"
echo "  certificate=${server_crt}"
echo "  certificateKey=${server_key}"
echo
echo "client conf (put CA into [Certificate.<name>], then tls-cert=<name>):"
cat "${ca_crt}"
