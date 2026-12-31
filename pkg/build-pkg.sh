#!/bin/sh
# Build the Vauban FreeBSD package from release binaries.
#
# The version is taken from [workspace.package] in Cargo.toml. The package
# carries it in the form pkg(8) orders (pkg-version.sh: 1.0.0-rc.1 becomes
# 1.0.0.r1); +POST_INSTALL shows the Cargo one. Both are written into copies
# of the metadata: the files under Git keep their placeholder, so a second
# build from the same tree gets its own version.
#
# Usage:  ./build-pkg.sh
#
# Prerequisites:
#   - just build --release   (or: just release)
#   - FreeBSD host with pkg(8) installed
set -e

SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
PROJECT_ROOT=$(cd "${SCRIPT_DIR}/.." && pwd)
STAGING="${SCRIPT_DIR}/staging"
VERSION=$(sed -n '/^\[workspace\.package\]/,/^version/{s/^version *= *"\(.*\)"/\1/p;}' "${PROJECT_ROOT}/Cargo.toml")
if [ -z "$VERSION" ]; then
    echo "ERROR: could not extract version from Cargo.toml"
    exit 1
fi
PKG_VERSION=$(sh "${SCRIPT_DIR}/pkg-version.sh" "${VERSION}")
RELEASE_DIR="${PROJECT_ROOT}/target/release"

echo "==> Building Vauban ${VERSION} package (package version ${PKG_VERSION})..."

# ---- Verify release binaries exist ----------------------------------------
_missing=""
for _bin in vauban-access vauban-audit vauban-auth vauban-mailer vauban-proxy-db vauban-proxy-iacs \
            vauban-proxy-mcp vauban-proxy-rdp vauban-proxy-ssh vauban-supervisor vauban-vault vauban-web; do
    if [ ! -f "${RELEASE_DIR}/${_bin}" ]; then
        _missing="${_missing} ${_bin}"
    fi
done
if [ -n "$_missing" ]; then
    echo "ERROR: missing release binaries:${_missing}"
    echo "Run 'just build --release' first."
    exit 1
fi

# ---- Clean previous staging -----------------------------------------------
rm -rf "${STAGING}"

# ---- Stage files -----------------------------------------------------------
echo "==> Staging files..."

mkdir -p "${STAGING}/usr/local/bin"
mkdir -p "${STAGING}/usr/local/libexec/vauban"
mkdir -p "${STAGING}/usr/local/etc/vauban/certs"
mkdir -p "${STAGING}/usr/local/etc/vauban/access"
mkdir -p "${STAGING}/usr/local/etc/rc.d"
mkdir -p "${STAGING}/usr/local/etc/newsyslog.conf.d"
mkdir -p "${STAGING}/usr/local/share/vauban/migrations"

for _svc in vauban-access vauban-audit vauban-auth vauban-mailer vauban-proxy-db vauban-proxy-iacs \
            vauban-proxy-mcp vauban-proxy-rdp vauban-proxy-ssh vauban-supervisor vauban-vault vauban-web; do
    install -m 755 "${RELEASE_DIR}/${_svc}" "${STAGING}/usr/local/libexec/vauban/"
done

install -m 644 "${PROJECT_ROOT}/config/vauban.conf" "${STAGING}/usr/local/etc/vauban/vauban.conf"
install -m 644 "${PROJECT_ROOT}/config/access/model.conf" "${STAGING}/usr/local/etc/vauban/access/model.conf"
install -m 644 "${PROJECT_ROOT}/config/access/default_policy.csv" "${STAGING}/usr/local/etc/vauban/access/policy.csv"
install -m 644 "${PROJECT_ROOT}/config/access/ldaps_mapping.conf" "${STAGING}/usr/local/etc/vauban/access/ldaps_mapping.conf"

cp -R "${PROJECT_ROOT}/vauban-db/migrations/"* "${STAGING}/usr/local/share/vauban/migrations/"

install -m 555 "${SCRIPT_DIR}/rc.d/vauban" "${STAGING}/usr/local/etc/rc.d/vauban"

# newsyslog(8) rotation policy for the daemon(8) log (/var/log/vauban.log,
# pidfile /var/run/vauban.pid -- see pkg/rc.d/vauban). Size threshold is
# 1048576 KiB (1 GiB). Dropped into the base newsyslog include dir so
# rotation is active out of the box.
install -m 644 "${SCRIPT_DIR}/newsyslog.conf.d/vauban.conf" \
    "${STAGING}/usr/local/etc/newsyslog.conf.d/vauban.conf"

# Privsep layout catalogue + apply helper (issue #40). The supervisor
# verifies the same repo file via include_str!; this copy is for
# +POST_INSTALL after sed -i has replaced vauban.conf.
install -m 644 "${SCRIPT_DIR}/privsep_fs_layout.list" \
    "${STAGING}/usr/local/share/vauban/privsep_fs_layout.list"
install -m 555 "${SCRIPT_DIR}/privsep_fs_apply.sh" \
    "${STAGING}/usr/local/share/vauban/privsep_fs_apply.sh"

# ---- Generate plist from staged migrations ---------------------------------
echo "==> Generating plist..."
PLIST="${SCRIPT_DIR}/plist"

cat > "${PLIST}" <<'PLIST_STATIC'
libexec/vauban/vauban-audit
libexec/vauban/vauban-auth
libexec/vauban/vauban-mailer
libexec/vauban/vauban-proxy-db
libexec/vauban/vauban-proxy-iacs
libexec/vauban/vauban-proxy-mcp
libexec/vauban/vauban-proxy-rdp
libexec/vauban/vauban-proxy-ssh
libexec/vauban/vauban-access
libexec/vauban/vauban-supervisor
libexec/vauban/vauban-vault
libexec/vauban/vauban-web
etc/vauban/vauban.conf
etc/vauban/access/model.conf
etc/vauban/access/policy.csv
etc/vauban/access/ldaps_mapping.conf
share/vauban/privsep_fs_layout.list
share/vauban/privsep_fs_apply.sh
PLIST_STATIC

for _mig_dir in $(ls -d "${STAGING}/usr/local/share/vauban/migrations"/*/ 2>/dev/null | sort); do
    _name=$(basename "${_mig_dir}")
    for _sql in up.sql down.sql; do
        if [ -f "${_mig_dir}/${_sql}" ]; then
            echo "share/vauban/migrations/${_name}/${_sql}" >> "${PLIST}"
        fi
    done
done

echo "etc/rc.d/vauban" >> "${PLIST}"

# newsyslog drop-in: @config so an operator's local edits survive upgrades
# (pkg writes .pkgnew instead of clobbering) and the file is removed on
# deinstall when unmodified.
echo "@config etc/newsyslog.conf.d/vauban.conf" >> "${PLIST}"

echo "@dir libexec/vauban" >> "${PLIST}"
echo "@dir etc/vauban/access" >> "${PLIST}"
echo "@dir etc/vauban/certs" >> "${PLIST}"
echo "@dir etc/vauban" >> "${PLIST}"

for _mig_dir in $(ls -d "${STAGING}/usr/local/share/vauban/migrations"/*/ 2>/dev/null | sort -r); do
    echo "@dir share/vauban/migrations/$(basename "${_mig_dir}")" >> "${PLIST}"
done

echo "@dir share/vauban/migrations" >> "${PLIST}"
echo "@dir share/vauban" >> "${PLIST}"

# ---- Package metadata, with its version ------------------------------------
METADATA=$(mktemp -d "${TMPDIR:-/tmp}/vauban-pkg.XXXXXX")
trap 'rm -rf "${METADATA}"' EXIT
for _script in +PRE_INSTALL +PRE_DEINSTALL +POST_DEINSTALL; do
    cp "${SCRIPT_DIR}/${_script}" "${METADATA}/${_script}"
done
sed "s/%%VERSION%%/${PKG_VERSION}/g" "${SCRIPT_DIR}/+MANIFEST" > "${METADATA}/+MANIFEST"
sed "s/%%VERSION%%/${VERSION}/g" "${SCRIPT_DIR}/+POST_INSTALL" > "${METADATA}/+POST_INSTALL"

# ---- Create package --------------------------------------------------------
echo "==> Creating package..."
pkg create \
    -m "${METADATA}" \
    -r "${STAGING}" \
    -p "${PLIST}" \
    -o "${SCRIPT_DIR}/"

echo "==> Package created: ${SCRIPT_DIR}/vauban-${PKG_VERSION}.pkg"
echo "==> Install with: pkg add ./vauban-${PKG_VERSION}.pkg"

rm -rf "${STAGING}"
rm -f "${PLIST}"
