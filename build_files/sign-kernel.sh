#!/usr/bin/env bash
set -euo pipefail

TARGET_DIR="${1:-/}"
SECRET_FILE="/run/secrets/kernel_secret"
PKGS=(sbsigntools openssl kmod xz zstd gzip)
INSTALLED_PKGS=0

log() { echo "[custom-kernel] $*"; }
error() { echo "[custom-kernel] Error: $*" >&2; exit 1; }

if [[ -r "$SECRET_FILE" ]]; then
    SECRET_VAL="$(< "$SECRET_FILE")"
elif [[ -n "${KERNEL_SECRET:-}" ]]; then
    SECRET_VAL="$KERNEL_SECRET"
else
    if [[ -d /run/secrets ]]; then
        log "Available entries in /run/secrets: $(ls -A /run/secrets 2>/dev/null | tr '\n' ' ')"
    fi
    error "No signing key found in /run/secrets or environment."
fi
unset KERNEL_SECRET

[[ -n "$SECRET_VAL" ]] || error "Signing key is empty"

key_stream() {
    if [[ "$SECRET_VAL" == *'\n'* ]]; then
        sed 's/\\n/\n/g' <<< "$SECRET_VAL"
    else
        cat <<< "$SECRET_VAL"
    fi
}

cleanup() {
    if (( INSTALLED_PKGS == 1 )); then
        dnf5 -y remove "${PKGS[@]}" >/dev/null 2>&1 || true
    fi
}
trap cleanup EXIT

resolve_cert() {
    local candidates=()
    [[ -n "${SIGNING_CERT:-}" ]] && candidates+=("$SIGNING_CERT")
    [[ -n "${MOK_CERT_PATH:-}" ]] && candidates+=("$MOK_CERT_PATH")
    candidates+=(
        "MOK.pem"
        "/tmp/MOK.pem"
        "build_files/MOK.pem"
        "/tmp/build_files/MOK.pem"
        "/ctx/build_files/MOK.pem"
        "/workspace/build_files/MOK.pem"
    )
    local candidate
    for candidate in "${candidates[@]}"; do
        if [[ -r "$candidate" ]]; then
            printf '%s\n' "$candidate"
            return 0
        fi
    done
    error "MOK public cert not found; copy MOK.pem into the image (e.g. /tmp/build_files/MOK.pem) or set SIGNING_CERT"
}

SIGNING_CERT="$(resolve_cert)"
CERT_DEST_DIR="${TARGET_DIR}/usr/share/cert"
MOK_PEM_DEST="${CERT_DEST_DIR}/MOK.pem"
MOK_CERT="${CERT_DEST_DIR}/MOK.der"

log "Installing required signing packages via dnf5..."
dnf5 -y install "${PKGS[@]}" >/dev/null
INSTALLED_PKGS=1

log "Validating key and certificate ($SIGNING_CERT)..."
openssl pkey -in <(key_stream) -noout >/dev/null 2>&1 || error "Invalid private key"
openssl x509 -in "$SIGNING_CERT" -noout >/dev/null 2>&1 || error "Invalid X509 cert"

KERNEL_DIR="$(find "${TARGET_DIR}/usr/lib/modules" -mindepth 1 -maxdepth 1 -type d -name "[0-9]*" | sort -V | tail -n 1)"
[[ -n "$KERNEL_DIR" ]] || error "No kernel directory found under ${TARGET_DIR}/usr/lib/modules"
KERNEL_VER="$(basename "$KERNEL_DIR")"

if [[ -f "$KERNEL_DIR/vmlinuz" ]]; then
    VMLINUZ="$KERNEL_DIR/vmlinuz"
elif [[ -f "${TARGET_DIR}/boot/vmlinuz-${KERNEL_VER}" ]]; then
    VMLINUZ="${TARGET_DIR}/boot/vmlinuz-${KERNEL_VER}"
else
    error "vmlinuz not found at $KERNEL_DIR/vmlinuz or ${TARGET_DIR}/boot/vmlinuz-${KERNEL_VER}"
fi

SIGN_FILE="$KERNEL_DIR/build/scripts/sign-file"
[[ -x "$SIGN_FILE" ]] || error "sign-file missing or not executable at $SIGN_FILE"

log "Signing kernel ($KERNEL_VER) from $VMLINUZ..."
SIGNED_VMLINUZ="$(mktemp)"
sbsign --key <(key_stream) --cert "$SIGNING_CERT" --output "$SIGNED_VMLINUZ" "$VMLINUZ"
install -m 0644 "$SIGNED_VMLINUZ" "$VMLINUZ"
rm -f "$SIGNED_VMLINUZ"

log "Signing modules..."
while IFS= read -r -d '' mod; do
    case "$mod" in
        *.ko)
            "$SIGN_FILE" sha256 <(key_stream) "$SIGNING_CERT" "$mod"
            ;;
        *.ko.xz)
            raw="${mod%.xz}"
            xz -d -q -f "$mod"
            "$SIGN_FILE" sha256 <(key_stream) "$SIGNING_CERT" "$raw"
            xz -z -q -f -T0 "$raw"
            ;;
        *.ko.zst)
            raw="${mod%.zst}"
            zstd -d -q -f --rm "$mod"
            "$SIGN_FILE" sha256 <(key_stream) "$SIGNING_CERT" "$raw"
            zstd -q -f -T0 --rm "$raw"
            ;;
        *.ko.gz)
            raw="${mod%.gz}"
            gzip -d -q -f "$mod"
            "$SIGN_FILE" sha256 <(key_stream) "$SIGNING_CERT" "$raw"
            gzip -q -f "$raw"
            ;;
    esac
done < <(find "$KERNEL_DIR" -type f \( -name "*.ko" -o -name "*.ko.xz" -o -name "*.ko.zst" -o -name "*.ko.gz" \) -print0)

unset SECRET_VAL
depmod -b "${TARGET_DIR}" -a "$KERNEL_VER"

log "Configuring MOK enrollment service..."
mkdir -p "$CERT_DEST_DIR" "${TARGET_DIR}/usr/lib/systemd/system"
if [[ "$(realpath -m "$SIGNING_CERT")" != "$(realpath -m "$MOK_PEM_DEST")" ]]; then
    install -m 0644 "$SIGNING_CERT" "$MOK_PEM_DEST"
fi
openssl x509 -in "$SIGNING_CERT" -outform DER -out "$MOK_CERT"

SERVICE="${TARGET_DIR}/usr/lib/systemd/system/mok-enroll.service"
cat <<'EOF' > "$SERVICE"
[Unit]
Description=Enroll MOK Key for Custom Kernel
DefaultDependencies=no
After=local-fs.target
Before=sysinit.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/bin/bash -c 'KERNEL_VERSION=$(uname -r); STAMP="/etc/.mok_enrolled"; SAVED_VERSION=$(cat "$STAMP" 2>/dev/null || echo ""); if [ "$SAVED_VERSION" != "$KERNEL_VERSION" ]; then if ujust enroll-secure-boot-key; then echo "$KERNEL_VERSION" > "$STAMP"; fi; fi'

[Install]
WantedBy=sysinit.target
EOF
chmod 0644 "$SERVICE"

mkdir -p "${TARGET_DIR}/usr/lib/systemd/system/sysinit.target.wants"
ln -sf /usr/lib/systemd/system/mok-enroll.service "${TARGET_DIR}/usr/lib/systemd/system/sysinit.target.wants/mok-enroll.service"

log "Done."
