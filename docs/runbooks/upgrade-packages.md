# Runbook: upgrade the Linux packages

[Supported releases](../supported-releases.md) says which versions get fixes.

This runbook is for the control plane from the `trstctl` `.deb` or `.rpm` package with
its bundled PostgreSQL, and for agents from the `trstctl-agent` package. With an
external PostgreSQL or event store, or on Kubernetes, use
[upgrade and rollback](upgrade-rollback.md).

Read [what behaves differently after 0.7.5](upgrade-rollback.md#what-behaves-differently-after-075)
first when you come from 0.7.5 or earlier.

## How long it takes

The console and issuance are unavailable from the moment you stop the service until the
new one is ready. For a small installation, plan for a few minutes. Servers on your hosts
keep serving their certificates. Renewals that fall due wait until the service is back.

## Before you stop anything

Keep the package that is installed now: you need the file to go back.

```bash
trstctl --version
ls trstctl_*.deb trstctl-*.rpm      # the old package file, or download that release again
```

## Upgrade

Upgrade the control plane first, then the agents.

1. **Stop the service.** An upgrade does not start a service that is stopped.

   ```bash
   sudo systemctl stop trstctl
   ```

2. **Install the new package.** Your edited settings file is kept.

   ```bash
   sudo apt-get install -o Dpkg::Options::=--force-confold ./trstctl_<new version>_amd64.deb
   sudo dnf install ./trstctl-<new version>-1.x86_64.rpm
   ```

3. **Back up and check.** The new program copies the stopped installation, checks the
   copy and asks whether it would start on it. None of this changes the installation.

   ```bash
   sudo trstctl-service backup
   sudo trstctl-service preflight /var/backups/trstctl/<the file it named>
   ```

   Continue only when the last command says `upgrade preflight: ready`, and note its
   `rollback:` line.
4. **Start the service and look at the result.**

   ```bash
   sudo systemctl start trstctl
   sudo curl --fail --silent --cacert /var/lib/trstctl/data/tls/internal-server.crt https://localhost:8443/readyz
   ```

   It answers with `"status":"ok"`. Sign in, open a certificate you know and compare its
   fingerprint, and check that the number of certificates and owners is what it was.

## Replace the host agents

An agent of the previous release keeps working with the new control plane. Replace it
once you are sure that you will not go back. Replace an agent of 0.7.5 or earlier at
once: it cannot finish a renewal that was interrupted, and it must be replaced within
[90 days of the installation's first start](../operations.md#the-certificates-trstctl-signs-for-itself).

```bash
sudo apt-get install -o Dpkg::Options::=--force-confold ./trstctl-agent_<new version>_amd64.deb
sudo dnf install ./trstctl-agent-<new version>-1.x86_64.rpm
```

The package restarts the agent, which keeps its identity, settings and certificates. An
agent that runs as root, through `enable-root` or your own drop-in, gets the new unit limits
when you run `sudo /usr/lib/trstctl-agent/enable-root` after the upgrade. Check it with `trstctl-agent --version`,
and on the console's **Agents** page.

## Go back

Go back with the agents first, then the control plane.

When the preflight said `redeploy_previous_binary`, install the previous package and
start it:

```bash
sudo systemctl stop trstctl
sudo apt-get install --allow-downgrades -o Dpkg::Options::=--force-confold ./trstctl_<old version>_amd64.deb
sudo dnf downgrade ./trstctl-<old version>-1.x86_64.rpm
sudo systemctl start trstctl
```

What you recorded on the new release stays. While the previous release runs, never run
`trstctl --rebuild` with it: a rebuild reads the whole history again, and some records
of the newer release can stop an organization.

If the previous program does not start on this data, or the preflight said
`restore_backup`, restore the backup **with the new program**, which is the one that can
do it, and then install the old package:

```bash
sudo systemctl stop trstctl
sudo mv /var/lib/trstctl/data /var/lib/trstctl-after-upgrade
sudo trstctl-service restore /var/backups/trstctl/<the backup from before the upgrade>
sudo apt-get install --allow-downgrades -o Dpkg::Options::=--force-confold ./trstctl_<old version>_amd64.deb
sudo systemctl start trstctl
```

Changes made after the backup are gone, including certificates issued or revoked since
then: see [after a restore](../disaster-recovery.md#after-a-restore). Keep
`/var/lib/trstctl-after-upgrade` until you no longer need it.
