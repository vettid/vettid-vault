#!/usr/bin/env bash
# install.sh: run once, as root, by vettid.org's release AMI build (EC2
# Image Builder, VAULT-RELEASES §8.3) from a staging directory holding the
# files of deploy/host/SHA256SUMS at the release's source commit, after
# they passed `sha256sum -c`. The component has already installed
# aws-nitro-enclaves-cli and amazon-cloudwatch-agent, and the release's
# /opt/vettid/vault-enclave.eif and /opt/vettid/bin/vault-parent.
# Idempotent. Enables the units but starts nothing (image build).
set -euo pipefail

cd "$(dirname "$0")"
[[ $(id -u) == 0 ]] || {
	echo "install.sh: must run as root" >&2
	exit 1
}

for f in /opt/vettid/vault-enclave.eif /opt/vettid/bin/vault-parent; do
	[[ -s $f ]] || {
		echo "install.sh: $f is missing (installed from the release assets first)" >&2
		exit 1
	}
done
chmod 0755 /opt/vettid/bin/vault-parent
command -v nitro-cli >/dev/null || {
	echo "install.sh: nitro-cli is not installed" >&2
	exit 1
}

install -d -m 0755 /opt/vettid /opt/vettid/bin /opt/vettid/etc /etc/vettid /etc/nitro_enclaves
install -d -m 0750 /var/log/vettid
install -m 0755 vault-host-config vault-lifecycle vault-time-check /opt/vettid/bin/
install -m 0644 amazon-cloudwatch-agent.json.tmpl /opt/vettid/etc/
install -m 0644 allocator.yaml /etc/nitro_enclaves/allocator.yaml
install -m 0644 vettid.logrotate /etc/logrotate.d/vettid
install -m 0644 vault-host-config.service vault-parent.service vault-enclave.service vault-lifecycle.service /etc/systemd/system/

# The host's one time source is Amazon Time Sync at its link-local address,
# reached without DNS: no time.aws.com (chrony-config's pool) and no public
# NTP pool (chronyd's fallback when chrony-config has not run), both names
# the DNS firewall refuses. A regular file in /etc/chrony.d also stops
# chrony-config adding sources, should it ever run.
install -d -m 0755 /etc/chrony.d /etc/systemd/system/chronyd.service.d
install -m 0644 chrony-link-local.sources /etc/chrony.d/link-local-ipv4.sources
install -m 0644 chronyd-default-sources.conf /etc/systemd/system/chronyd.service.d/default-sources.conf

systemctl daemon-reload
systemctl enable nitro-enclaves-allocator.service vault-host-config.service vault-enclave.service \
	vault-parent.service vault-lifecycle.service
# vault-host-config starts the CloudWatch agent once its configuration is
# rendered.
systemctl disable amazon-cloudwatch-agent.service 2>/dev/null || true

# The host's DNS firewall blocks the package repositories: no background
# metadata refreshes or automatic updates (updates come as a new AMI).
for t in dnf-makecache.timer dnf-automatic.timer dnf-automatic-install.timer \
	dnf-automatic-download.timer dnf-automatic-notifyonly.timer; do
	systemctl disable --now "$t" 2>/dev/null || true
	systemctl mask "$t"
done

# update-motd runs dnf (updateinfo, check-release-update) at each boot
# (update-motd-onboot.timer, which update-motd-2.3-1.amzn2023.0.2 ships)
# and every 12-24 h; chrony-config writes the time.aws.com pool (and runs
# every 30 minutes). Masking a unit that is not installed is harmless.
# /etc/sysconfig/chronyd keeps USE_AMAZON_NTP_POOL as shipped: chrony-config
# is masked and stops at our source file anyway, and "no" would make it link
# the public NTP pool instead.
masked=(update-motd.service update-motd.timer update-motd-onboot.timer chrony-config.service chrony-config.timer)
for u in "${masked[@]}"; do
	systemctl disable --now "$u" 2>/dev/null || true
	systemctl mask "$u"
done
systemctl enable chronyd.service
systemctl daemon-reload
# The motd update-motd last wrote (the image build's available updates).
if [[ -f /var/lib/update-motd/motd ]]; then
	: >/var/lib/update-motd/motd
fi

# Fail the image build if chronyd would read any other source, if
# chronyd is missing or not enabled, if an update-motd or chrony-config unit
# is not masked or chronyd requires one, or if chronyd's start commands add
# a source (AL2023 renaming the drop-in this replaces).
bash chrony-sources-check /
[[ -x /usr/sbin/chronyd ]] || {
	echo "install.sh: chronyd is not installed" >&2
	exit 1
}
[[ $(systemctl is-enabled chronyd.service 2>/dev/null || true) == enabled ]] || {
	echo "install.sh: chronyd.service is not enabled" >&2
	exit 1
}
mapfile -t units < <(systemctl list-unit-files --no-legend --plain 'update-motd*' 'chrony-config*' | awk '{print $1}')
for u in "${masked[@]}" "${units[@]}"; do
	[[ $(systemctl is-enabled "$u" 2>/dev/null || true) == masked ]] || {
		echo "install.sh: $u is not masked" >&2
		exit 1
	}
done
for p in Requires Requisite BindsTo; do
	for u in $(systemctl show -p "$p" --value chronyd.service); do
		[[ $(systemctl is-enabled "$u" 2>/dev/null || true) != masked ]] || {
			echo "install.sh: chronyd.service $p masked $u" >&2
			exit 1
		}
	done
done
# chronyd starts as AL2023 ships it: its options (-F 2) from
# /etc/sysconfig/chronyd only, no -f or directives on the command line.
[[ $(systemctl show -p ExecStart chronyd.service | grep -o 'argv\[\]=[^;]*') == 'argv[]=/usr/sbin/chronyd $OPTIONS ' &&
	$(systemctl show -p EnvironmentFiles --value chronyd.service) == '/etc/sysconfig/chronyd (ignore_errors=yes)' &&
	-z $(systemctl show -p Environment --value chronyd.service) &&
	$(grep -E '^[[:space:]]*(export[[:space:]]+)?OPTIONS=' /etc/sysconfig/chronyd) == 'OPTIONS="-F 2"' ]] || {
	echo "install.sh: chronyd does not start as AL2023 ships it (ExecStart, OPTIONS)" >&2
	exit 1
}
start=$(systemctl show -p ExecStartPre -p ExecStart -p ExecStartPost chronyd.service)
if [[ $start == *pool* ]]; then
	echo "install.sh: a chronyd start command names a pool" >&2
	exit 1
fi
mapfile -t cmds < <(grep -o 'argv\[\]=[^;]*' <<<"$start")
for c in "${cmds[@]}"; do
	c=${c#'argv[]='}
	c=${c%' '}
	if [[ $c != '/usr/bin/mkdir -p /run/chrony.d' && $c == */run/chrony.d* ]]; then
		echo "install.sh: a chronyd start command adds a source: $c" >&2
		exit 1
	fi
done

echo "install.sh: installed; units enabled (not started)"
