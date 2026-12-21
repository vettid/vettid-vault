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
# the DNS firewall refuses. A non-empty /etc/chrony.d/*.sources that is
# not a symlink also stops chrony-config adding sources, should it ever run.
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

# update-motd runs dnf (updateinfo, check-release-update) at each boot and
# every 12-24 h; update-motd-onboot.timer (shipped by update-motd
# 2.3-1.amzn2023.0.2) is masked in case the installed release has it, and
# masking a unit that is not installed is harmless. chrony-config
# writes the time.aws.com pool (and runs every 30 minutes).
# /etc/sysconfig/chronyd keeps USE_AMAZON_NTP_POOL as shipped: chrony-config
# is masked, and in amazon-chrony-config 4.3-1.amzn2023.0.6 it exits on a
# non-empty /etc/chrony.d/*.sources that is not a symlink, while "no" makes
# it link the public NTP pool (public_pool).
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

# Fail the image build if chronyd would read any other source, or a file
# it reads holds a control character other than tab or a line over 1024
# bytes (chrony-sources-check), or if chronyd is missing, not enabled or not
# started as AL2023 ships it, an update-motd or chrony-config unit is not
# masked, a unit in chronyd's Requires, Requisite or BindsTo is not loaded
# (masked or missing), or chronyd's start commands add a source, as when
# AL2023 renames the drop-in this replaces (chrony-units-check).
bash chrony-sources-check /
bash chrony-units-check / "${masked[@]}"

echo "install.sh: installed; units enabled (not started)"
