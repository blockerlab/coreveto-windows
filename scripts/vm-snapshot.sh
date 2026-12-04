#!/usr/bin/env bash
set -euo pipefail

# Instant 0-byte APFS Copy-on-Write snapshot manager for UTM (.utm) VMs on macOS.
# Always save a clean snapshot BEFORE testing Admin Demotion, Service DACLs, or Boot-Time WFP!

UTM_DOCS="${HOME}/Library/Containers/com.utmapp.UTM/Data/Documents"
SNAP_DIR="${HOME}/CoreGuard-VM-Snapshots"
UTMCTL="/Applications/UTM.app/Contents/MacOS/utmctl"

usage() {
  cat << 'EOF'
Usage:
  bash ./scripts/vm-snapshot.sh list
  bash ./scripts/vm-snapshot.sh save "<VM Name>" "<snapshot-name>"
  bash ./scripts/vm-snapshot.sh restore "<VM Name>" "<snapshot-name>"
EOF
}

cmd="${1:-}"
case "$cmd" in
  list)
    echo "=== UTM VMs in $UTM_DOCS ==="
    ls -1 "$UTM_DOCS" 2>/dev/null | grep '\.utm$' || echo "(none yet)"
    echo ""
    echo "=== Saved APFS Snapshots in $SNAP_DIR ==="
    ls -1 "$SNAP_DIR" 2>/dev/null || echo "(none yet)"
    ;;

  save)
    vm_name="${2:-}"
    snap_name="${3:-}"
    if [[ -z "$vm_name" || -z "$snap_name" ]]; then usage; exit 2; fi

    src="$UTM_DOCS/${vm_name%.utm}.utm"
    if [[ ! -d "$src" ]]; then
      echo "ERROR: VM bundle not found at $src" >&2
      exit 1
    fi

    if [[ -x "$UTMCTL" ]]; then
      state="$("$UTMCTL" status "$vm_name" 2>/dev/null || true)"
      if [[ "$state" == *"started"* ]]; then
        echo "ERROR: Shut down VM '$vm_name' in UTM before taking an APFS snapshot (current state: $state)." >&2
        exit 1
      fi
    fi

    mkdir -p "$SNAP_DIR"
    dst="$SNAP_DIR/${vm_name%.utm}__${snap_name}.utm"
    rm -rf "$dst"
    cp -c -R "$src" "$dst"
    echo "Saved instant APFS CoW snapshot -> $dst"
    ;;

  restore)
    vm_name="${2:-}"
    snap_name="${3:-}"
    if [[ -z "$vm_name" || -z "$snap_name" ]]; then usage; exit 2; fi

    src="$SNAP_DIR/${vm_name%.utm}__${snap_name}.utm"
    dst="$UTM_DOCS/${vm_name%.utm}.utm"
    if [[ ! -d "$src" ]]; then
      echo "ERROR: Snapshot not found at $src" >&2
      exit 1
    fi

    if [[ -x "$UTMCTL" ]]; then
      state="$("$UTMCTL" status "$vm_name" 2>/dev/null || true)"
      if [[ "$state" == *"started"* ]]; then
        echo "ERROR: Stop VM '$vm_name' in UTM before restoring snapshot." >&2
        exit 1
      fi
    fi

    staged="${dst}.restoring.$$"
    rm -rf "$staged"
    cp -c -R "$src" "$staged"
    rm -rf "$dst"
    mv "$staged" "$dst"
    echo "Restored VM '$vm_name' from APFS snapshot '$snap_name'."
    ;;

  *)
    usage
    exit 2
    ;;
esac
