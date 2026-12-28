# FWMan for Netcatty

An agentless firewall workbench for Linux hosts saved in [Netcatty](https://github.com/binaricat/Netcatty). Inspect firewall rules, listening sockets, and Docker port publications over Vault SSH. Manage a dedicated nftables table with a preview, a timed trial, and rollback.

## Install in Netcatty

FWMan 0.2.2 targets Netcatty 2.x (including 2.0.1-rc.3) with plugin API `>=0.2.0 <0.3.0`. FWMan 0.1.73 is the release for Netcatty 1.2.4.

1. [Build the package from source](#build-test-and-package).
2. In Netcatty, open **Settings → Plugins → Browse → Import .ncpkg** and select `dist/fwman-0.2.2.ncpkg`.
3. Review the requested permissions and enable **FWMan**.
4. Open **Vault → Extensions → Firewall**, click **Select from Vault**, and pick your saved Linux SSH hosts. For a new host, establish trust in its SSH host key through a regular Vault connection first.

The plugin ID is `io.github.fwman`. FWMan follows the Netcatty locale, with English and Russian translations and an English fallback.

## Highlights

- **Fleet inspection** with a searchable server list, per-host refresh, and a count of the FWMan rules currently applied on each server. A dash means the count is unavailable.
- **Firewall and socket inventory** with views for nftables, UFW, firewalld, and iptables, plus raw configuration and a **Listening ports** tab on each server page.
- **Managed nftables rules** for input, output, and eligible forward traffic, with IPv4/IPv6, CIDR, TCP, UDP, ICMP, and port lists and ranges. Changes are scoped to `inet fwman`.
- **Source allowlists** for host ports and for TCP or UDP ports published by a local Docker daemon.
- **Fleet operations** for adding, copying, deleting, or resetting managed rules on up to 12 hosts per write operation. Preflight and trial results are shown for each host.
- **Backups and history** stored in the Netcatty plugin profile. Restore an earlier FWMan ruleset through the same trial workflow.

## Host requirements

| Operation | Requirements |
| --- | --- |
| Inspect Linux hosts | A saved Vault SSH host, `ip`, `ss`, `ps`, and the relevant firewall tools. Reading protected rules and socket owners requires root or administrator-configured non-interactive `sudo -n`. |
| Manage `inet fwman` | `nft`, a running systemd instance, `systemd-run`, `flock`, root or `sudo -n`, and a fresh direct SSH connection for reachability checks. Larger commands also use `gzip` and `base64` on the host. |
| Restrict Docker ports | An accessible local Docker socket and an active TCP or UDP host-port publication. |

UFW, firewalld, and iptables are inspection backends. FWMan blocks writes when UFW, firewalld, or `iptables-legacy` is active, or when it cannot verify the firewall state. Hosts reachable only through a bastion can be inspected through Vault. Third-party forward chains or NAT also restrict edits to **Forward**.

Rules reported by `iptables-nft` can also appear in the nftables view.

Status dots are green for active firewalls or an installed FWMan service, gray for inactive firewalls or an absent service, and orange when the status is unknown or has not been checked. Hover over a dot to see its exact status.

Notices use gray for information, amber for warnings, red for errors, and green for confirmed success.

## Work with rules

### Preview, apply, and save

1. Open a host, then choose **Rules → Backend → nftables**. Use **Add rule** to create a rule or select a source under **Copy rules from a server**. Copying skips equivalent rules and appends the remaining rules to their respective chains. Review copied addresses and interface names for the target host.
2. Review the per-host diff and warnings. Choose **Change selection** to return to the editor or selection before starting the trial. FWMan runs `nft -c`, checks for changes to the live configuration, and evaluates whether rules could block the current SSH connection. Include the current SSH source when creating an allowlist for the SSH port.
3. Start the trial. FWMan arms a server-side systemd rollback timer, applies the change as one nftables transaction, and probes SSH again. Choose **Save** within three minutes or select **Rollback**. The timer can restore the previous table if Netcatty closes or loses contact before confirmation. If it detects an external change to the trial table, it avoids overwriting that change.
4. Saving writes `/etc/fwman/nftables.conf`. The first save enables `fwman.service` to reload confirmed rules on boot, or uses an existing supported include at the end of `/etc/nftables.conf` when `nftables.service` is active.

The **FWMan service** indicator in the server list and host overview reports whether the `fwman.service` unit file is present. Hosts that load FWMan rules through the nftables include can have saved rules with the service shown as **Not installed**.

An accept verdict in one nftables base chain can still be followed by a drop or reject in another. External reachability also depends on routing and any other active filtering chains. [nftables manual](https://manpages.debian.org/trixie/nftables/nft.8.en.html).

### Restrict a published Docker port

On the server page, open **Add rule → Restrict Docker port**, select the TCP or UDP publication and incoming interface, and enter allowed IPv4 or IPv6 addresses or CIDRs. Use commas or one source per line. Preview, start a trial, and save the restriction.

FWMan matches the published host address, protocol, and host port before DNAT. For a publication such as `1242:8080`, the rule matches `1242`. Sources outside the allowlist are dropped on the selected interface. On a dual-stack publication, include sources from both address families when both should retain access. Allowed traffic continues through Docker's filtering. [Docker port publishing](https://docs.docker.com/engine/network/port-publishing/).

### Delete selected rules

On a server, open **Rules → Backend → nftables** and select the FWMan rules to delete. The checkbox in the header selects all matching FWMan rules across pages. Choose **Delete selected rules** to review and apply the deletions together through the usual trial and confirmation.

To delete the same rules on multiple servers, first select the target servers in the server list. Then open the source server, select the rules, and choose **Delete rules on selected servers**. The preview shows matching rules to delete and warns about each missing match. FWMan skips targets with no matches and blocks deletion on a target with ambiguous matches. Delete Docker restrictions on each server separately.

### Reset managed rules

Choose **Reset FWMan rules** on a host, or **Reset rules on selected servers** for multiple hosts. The trial removes `inet fwman` temporarily, which can expose ports previously restricted by FWMan. Rollback restores the table. Confirming the reset removes the saved rules and FWMan's boot configuration. FWMan stops the reset when it detects an existing include of its config or local modifications to its service.

A reset preserves the Vault binding, history, and local backups. **Remove selected from FWMan** removes the bindings from the workbench and leaves the servers in Vault with their current firewall rules in effect.

## Build, test, and package

Use Node.js 22 or newer and npm. Run these commands from the repository root.

```sh
npm ci
npm run lint
npm test
npm run pack
```

`npm run pack` type-checks and builds the plugin bundle, checks the manifest against Netcatty 2.0.1-rc.3 and plugin API 0.2.0, and validates the resulting archive. It writes `dist/fwman-0.2.2.ncpkg` and `dist/SHA256SUMS`. The lockfile pins dependencies, including the Netcatty contract, SDK, and CLI archives in `vendor/`.

### GitHub Actions

Pull requests into `main` and pushes to `main` run the tests and upload the validated package and checksums as a workflow artifact. A successful push to `main` also publishes those files to GitHub Releases once per version, with a `v<version>` tag on the built commit. For a new release, update the version in `netcatty.plugin.json`, `package.json`, and `package-lock.json` before pushing.

### Debian integration lab

`tests/debian-lab.ts` exercises SSH inspection and real firewall transactions in a disposable Debian 13 VM. It expects a `fwman` user with non-interactive sudo, an SSH port forwarded to local loopback, and a clean FWMan configuration. Use a dedicated test key and known-hosts file for the VM.

```text
node --import tsx tests/debian-lab.ts KEY KNOWN_HOSTS PORT [--watchdog] [--reboot]
```

`--watchdog` interrupts the test SSH channel to exercise timed rollback. `--reboot` reboots the lab VM to check persistence. Earlier manual checks covered Debian 13 with nftables, UFW, firewalld, and Docker, plus local package import and Vault workflows in Netcatty 1.2.4 on Windows.

## Security and licensing

FWMan runs in Netcatty's QuickJS plugin runtime. React describes the interface using semantic SDK components, which Netcatty renders in GPUI. Netcatty mediates Vault host selection, SSH execution, reachability checks, and native dialogs. FWMan uses Vault host bindings to identify servers.

FWMan is licensed under GPL-3.0-or-later. See [LICENSE](LICENSE) and [NOTICE](NOTICE) for dependency attribution and corresponding Netcatty source.
