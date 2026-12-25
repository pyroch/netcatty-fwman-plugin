import { table } from './rules';
import { shellQuote } from './ssh';

const directory = '/etc/fwman';
export const committed = directory + '/nftables.conf';
const loader = directory + '/load-nftables';
const service = 'fwman.service';
export const unitPath = '/etc/systemd/system/' + service;

const unit = [
  '[Unit]',
  'Description=Restore the FWMan nftables table',
  'After=nftables.service netfilter-persistent.service',
  'Before=docker.service ssh.service sshd.service',
  '',
  '[Service]',
  'Type=oneshot',
  'RemainAfterExit=yes',
  'RuntimeDirectory=fwman',
  'RuntimeDirectoryMode=0700',
  'RuntimeDirectoryPreserve=yes',
  'UMask=0077',
  'ExecStart=/bin/sh ' + loader,
  '',
  '[Install]',
  'WantedBy=multi-user.target',
].join('\n');

const load = [
  'set -eu',
  'export LC_ALL=C PATH=/usr/sbin:/usr/bin:/sbin:/bin',
  'exec 9>/run/fwman/lock',
  'flock -w 10 9',
  'config=' + committed,
  'test -s "$config" || exit 0',
  'test ! -L "$config" && test "$(stat -c "%u:%a" "$config")" = 0:600',
  'tmp=$(mktemp /run/fwman/boot.XXXXXXXX)',
  'trap \'rm -f -- "$tmp"\' EXIT',
  'tables=$(nft list tables)',
  'if printf "%s\\n" "$tables" | grep -Fxq "table inet ' + table + '"; then',
  '  nft -n -s list table inet ' + table + ' > "$tmp"',
  '  cmp -s "$tmp" "$config" || { echo "Existing FWMan table differs from the saved policy" >&2; exit 1; }',
  'else',
  '  printf "create table inet ' + table + '\\n" > "$tmp"',
  '  cat "$config" >> "$tmp"',
  '  nft -f "$tmp"',
  'fi',
].join('\n');

export const committedMatches = [
  'committed_matches() {',
  '  if [ -e "$config" ] || [ -L "$config" ]; then cmp -s "$config" "$1"; else test ! -s "$1"; fi',
  '}',
].join('\n');

export const checkPersistence = [
  'store=' + directory,
  'if [ -e "$store" ] || [ -L "$store" ]; then',
  '  test -d "$store" && test ! -L "$store" && test "$(stat -c "%u:%a" "$store")" = 0:700 || fail "Invalid /etc/fwman directory"',
  'fi',
  'if [ -e "$config" ] || [ -L "$config" ]; then',
  '  test -f "$config" && test ! -L "$config" && test "$(stat -c "%u:%a" "$config")" = 0:600 || fail "Invalid /etc/fwman/nftables.conf"',
  'fi',
  'command -v systemd-run >/dev/null && systemctl show -p Version --value >/dev/null || fail "FWMan requires a running systemd for rollback and persistence"',
  'persistence=unit',
  'if [ -f /etc/nftables.conf ] &&',
  '  [ "$(sed "/^[[:space:]]*#/d; /^[[:space:]]*$/d" /etc/nftables.conf | tail -n 1)" = ' +
    shellQuote('include "/etc/fwman/nftables.conf"') + ' ] &&',
  '  [ "$(systemctl is-enabled nftables.service)" = enabled ] && systemctl is-active --quiet nftables.service &&',
  '  systemctl show -p ExecStart --value nftables.service | grep -Eq "argv\\[\\]=[^;]+ -f /etc/nftables\\.conf ;"; then',
  '  persistence=include',
  'fi',
].join('\n');

export const provisionPersistence = [
  'if [ ! -d "$store" ]; then mkdir -m 700 "$store"; fi',
  'if [ "$persistence" = unit ]; then',
  '  service=' + service,
  '  unit=' + unitPath,
  '  fragment=$(systemctl show -p FragmentPath --value "$service" 2>/dev/null || true)',
  '  test -z "$fragment" || test "$fragment" = "$unit" || fail "Reserved FWMan service name is already in use"',
  '  test -z "$(systemctl show -p DropInPaths --value "$service" 2>/dev/null || true)" || fail "FWMan service has local overrides"',
  '  provision_file() (',
  '    target=$1; mode=$2',
  '    tmp=$(mktemp "$target.XXXXXXXX")',
  '    trap \'rm -f -- "$tmp"\' EXIT',
  '    cat > "$tmp"',
  '    chmod "$mode" "$tmp"',
  '    if [ -e "$target" ] || [ -L "$target" ]; then',
  '      test -f "$target" && test ! -L "$target" && test "$(stat -c "%u:%a" "$target")" = "0:$mode" && cmp -s "$tmp" "$target" ||',
  '        fail "Existing FWMan file differs from the expected version: $target"',
  '    else',
  '      ln -T "$tmp" "$target"',
  '    fi',
  '  )',
  '  provision_file ' + loader + ' 600 <<\'FWMAN_BOOT_LOADER\'',
  load,
  'FWMAN_BOOT_LOADER',
  '  provision_file "$unit" 644 <<\'FWMAN_BOOT_UNIT\'',
  unit,
  'FWMAN_BOOT_UNIT',
  '  systemctl enable "$service" >/dev/null',
  '  test "$(systemctl show -p FragmentPath --value "$service")" = "$unit" &&',
  '    test -z "$(systemctl show -p DropInPaths --value "$service")" &&',
  '    test "$(systemctl is-enabled "$service")" = enabled || fail "FWMan boot service could not be verified"',
  'fi',
].join('\n');

export const checkResetPersistence = [
  'if [ -f /etc/nftables.conf ] && sed "/^[[:space:]]*#/d" /etc/nftables.conf | grep -q "/etc/fwman"; then',
  '  fail "Remove the FWMan include from /etc/nftables.conf before resetting FWMan"',
  'fi',
  'service=' + service,
  'unit=' + unitPath,
  'fragment=$(systemctl show -p FragmentPath --value "$service" 2>/dev/null || true)',
  'test -z "$fragment" || test "$fragment" = "$unit" || fail "Reserved FWMan service name is already in use"',
  'test -z "$(systemctl show -p DropInPaths --value "$service" 2>/dev/null || true)" || fail "FWMan service has local overrides"',
  'verify_reset_file() {',
  '  if [ -e "$1" ] || [ -L "$1" ]; then',
  '    test -f "$1" && test ! -L "$1" && test "$(stat -c "%u:%a" "$1")" = "0:$2" && cmp -s "$1" - ||',
  '      fail "Existing FWMan file differs from the expected version: $1"',
  '  fi',
  '}',
  'verify_reset_file "$unit" 644 <<\'FWMAN_BOOT_UNIT\'',
  unit,
  'FWMAN_BOOT_UNIT',
  'verify_reset_file ' + loader + ' 600 <<\'FWMAN_BOOT_LOADER\'',
  load,
  'FWMAN_BOOT_LOADER',
].join('\n');

export const removePersistence = [
  'if [ -f "$unit" ]; then',
  '  systemctl disable --now "$service" >/dev/null',
  '  rm -f -- "$unit"',
  'fi',
  'if [ -n "$fragment" ]; then systemctl daemon-reload; fi',
  'rm -f -- "$config" ' + loader,
  'if [ -d "$store" ] && [ -z "$(find "$store" -mindepth 1 -maxdepth 1 -print -quit)" ]; then rmdir "$store"; fi',
].join('\n');
