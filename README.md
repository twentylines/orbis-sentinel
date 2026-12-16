# Orbis Sentinel

Orbis Sentinel is the independent maintenance and recovery companion for [Orbis](https://github.com/twentylines/orbis).

The current source provides a read-only local service, component version status, a private persistent job journal, and shared Linux telemetry sampling. Telemetry reports total-machine CPU use, memory, network traffic, configured filesystem capacity, and available thermal readings. Missing observations remain unavailable. A separate sampling process keeps slow hardware or filesystem reads out of API handlers. Expired samples are marked stale.

The job journal records work and progress. A privileged supervisor must separately authorize system operations and establish ownership before executing them. Interrupted claims remain pending for reconciliation.

This is pre-release software. The gateway, recovery interface, privileged lifecycle operations and OTA artifacts are not available yet. The local service does not replace the existing Orbis host daemon or make update and restore decisions.

## Local service

Linux and Python 3.10 or newer are required. No third-party Python packages are needed. Start the service with an existing private runtime directory owned by the service user:

```sh
python3 -I bin/orbis-sentinel --socket /run/orbis-sentinel/api.sock
```

The directory must be mode `0700`; existing socket paths are refused. Repeat `--disk-path /path` to monitor selected filesystems. The default is `/`. The service does not open a TCP port. Unix peer credentials restrict API access to root and the service user.

Read-only GET endpoints under `/sentinel/api/v1` include `health`, `status`, `telemetry`, `system-readings`, `progress`, `handoff-status` and `console`. Status reports the running Sentinel source version. Orbis health remains `unknown`; a responding Sentinel or a completed update record does not establish Orbis health. Telemetry responses include their observation age and an explicit ready, starting, stale or unavailable state. A failed sampler is restarted only after its owned process exits; repeated failures stop automatic restarts.

The optional `--observer-socket` connects to an enrolled, read-only host progress socket. Sentinel verifies its root owner, group, permissions, inode identity, connected server credentials and protocol capability. It reports the protected update's actual phase and download byte counts. Missing, invalid or expired observations become unavailable; progress never authorizes a recovery action or establishes that routing can return to Orbis.

## Recovery console

The fixed GET route `/sentinel/api/v1/console` returns a versioned JSON envelope containing the recovery document. Only trusted local peers can read the socket. The normal dashboard and the maintenance responder serve this document at `/recovery/`. On a mixed installation they retain the previous static page until the new component is available.

The Sentinel source tree carries a snapshot of the controls in `console/`. To refresh it, run `bun build recovery/index.html --production --minify --outdir <new-directory>` from the matching Orbis frontend with its locked dependencies. Review the new output, replace the four snapshot files together and qualify the Sentinel release. The build embeds the controls, stylesheet and font into the shell from `web/console.html`. Its full digest is part of the release manifest. A console change requires a new signed Sentinel identity in the coordinating Orbis release.

The emergency view works without dashboard scripts. During maintenance, an interrupted update can be recovered with an enrolled key over HTTPS. The browser signs the challenge locally. Ordinary controls still require the operator session, and pending resets require explicit confirmation. The separately enrolled recovery HTTPS listener is required when neither the dashboard nor the maintenance responder can serve the usual address.

## Release staging

`packaging/build_release.py` creates a reproducible source archive and checksum. The installer-side `packaging/stage_release.py` verifies a local archive against an already-approved checksum and component version, checks its complete manifest, and prepares an immutable version directory. It rejects links, unexpected files, unsafe permissions and replacement of an existing version.

Create a trusted releases directory first. System installations use root ownership and mode `0755`. Supply the expected checksum from approved release metadata:

```sh
python3 packaging/stage_release.py \
  --artifact orbis-sentinel-0.1.0-dev.10.tar.gz \
  --sha256 "$RELEASE_SHA256" \
  --version 0.1.0-dev.10 \
  --releases /opt/orbis-sentinel/releases
```

The tool checks the written files before publication and returns the prepared directory with `activated: false`. It leaves `current`, service units and running jobs unchanged. The checksum establishes byte integrity; publisher authentication remains the installer's responsibility. Automatic installer/OTA wiring and supervisor-authorized activation are still pending. Unexpected prepared-tree changes or a destination-parent change after publication require review of the retained directory before retrying.

For publisher-authenticated staging, `packaging/verify_release.py` runs a trusted GitHub CLI executable against the downloaded archive and Sigstore bundle before calling the stager. It requires the reviewed checksum, version and full source commit. Verification constrains the publisher repository and numeric identity, main branch, package workflow, source and signer revisions, certificate issuer and GitHub-hosted runner. A valid signature from another publisher or revision is rejected.

Pass absolute canonical paths with `--artifact`, `--bundle`, `--releases`, `--workspace` and `--verifier`, together with `--sha256`, `--version` and `--source-commit`. The releases directory must already exist; the workspace must be a fresh sibling or separate directory under trusted ownership. The verifier executable and its ancestors must be owned by root or the invoking user and must not be writable by other users. Obtain that executable through an independently trusted installation, or prepare a reviewed official Linux archive with the separate [pinned verifier bootstrap](packaging/verifier-bootstrap.md). The consumer does not download or bootstrap its own trust dependency.

The consumer snapshots and pins both inputs, bounds the verifier process and retains private diagnostics and its cache inside the workspace. It returns `publisherVerified: true` only after cryptographic verification, publisher policy and archive staging pass. It still returns `activated: false`: service activation, installer/OTA integration and recovery authority remain separate work. Preserve a failed workspace for review and use a new workspace for any retry.

## systemd

The units in `packaging/systemd` run the local service as an unprivileged dynamic user and retain a root-only socket across service restarts. They expect the source bundle at `/opt/orbis-sentinel/current`. Install both unit files under `/etc/systemd/system`, then enable both `orbis-sentinel.socket` and `orbis-sentinel.service` to keep the service running after boot. The systemd-created socket directory uses mode `0755`; this differs from the private directory required by standalone mode because systemd owns the socket and passes its listening descriptor to the service.

Keep the existing Orbis host service enabled. These units provide status and telemetry only; they do not enroll Orbis, expose a browser interface or grant privileged recovery access.

### Local recovery certificates

The guided Orbis installer can configure the default `https://localhost:9443` transport under verified installer and Host copy custody. Sentinel uses a localhost-only certificate authority and retains the exact approval and certificate generation across retries. The administrator trusts the exported installation CA on the recovery browser and completes recovery worker approval and emergency-key enrollment before signing in.

### Tailscale recovery certificates

A compatible Orbis installer can prepare the first Tailscale recovery HTTPS review from `/etc/orbis-sentinel/recovery-tailscale-https/provisioning.json`. This Root-owned directory uses mode `0700` and the provisioning document uses mode `0600`. The document uses schema `orbis.sentinel-recovery-tailscale-https-provisioning.v1` and contains the exact HTTPS `origin`, `tailnet`, `nodeId`, `tag`, and private `relayPort` for the dedicated node. The origin includes its port and uses the node's fully qualified MagicDNS name. Sentinel checks the verified installer selection, the live Dashboard listeners and the native recovery node before staging the review. Existing recovery endpoints are preserved.

A protected recovery HTTPS v3 request can set `nativeCertificate` to `true` to obtain a certificate from the dedicated recovery node. The node must already be enrolled, have Tailscale HTTPS certificates enabled, and have the reviewed private TCP mapping. Its tag, node ID, tailnet and hostname must match the request. The review uses the dedicated host socket and stores the exact certificate and key in the private operation directory. Leave the manual `import-chain.pem` and `import-key.pem` inputs absent when using this option.

Run the installed Sentinel's `--review-recovery-https OPERATION_ID` command to prepare the operation. Activation requires the matching Root approval. After the first activation, rerun the guided Orbis installer to prepare the matching recovery worker review. The worker checks the dedicated loopback listener with the approved hostname and certificate, independent of Tailscale and app DNS. The relay separately verifies the active administrator-only tailnet policy before enabling remote recovery.

For unattended policy checks, create a Tailscale OAuth client with read access to the policy file, device core fields and device posture attributes. In the existing Root-only relay verification directory, the 0600 `policy-token` file can hold a JSON object containing only `clientId` and `clientSecret`. Sentinel exchanges the credentials for a short-lived token through Tailscale's HTTPS endpoint and requests only `policy_file:read`, `devices:core:read` and `devices:posture_attributes:read`. Access tokens stay in memory. Existing files containing a single bearer token continue to work. Use the Tailscale admin console to replace or revoke the client. [Tailscale OAuth clients](https://tailscale.com/docs/features/oauth-clients) · [Credential scopes](https://tailscale.com/docs/reference/trust-credentials)

For a reviewed renewal, use a new operation referencing the selected certificate receipt. The relay can follow the approved successor on the same route using its existing policy review. A backend attachment using the atomic credential selector keeps its existing recovery owner and emergency key. Sentinel verifies the new certificate against that owner before completing the renewal. If the restart response is lost, rerun the same approved operation to recover its result. Legacy attachments that load a fixed credential require coordinated migration.

Enabling persistent recovery for a dedicated native node also installs the Sentinel renewal timer. The daily check renews a published attachment when its certificate has 30 days or less remaining. It uses the same reviewed node and route and waits if the provider still offers the installed leaf. An interrupted rotation resumes from protected state on the next invocation. After a confirmed rollback, a later UTC day can retry the same eligible certificate. The installed Root command `--renew-tailscale-recovery-https` runs the same check on demand.

An approved recovery route and renewal timer use their retained signed Sentinel package during telemetry collector upgrades. Preserve the release directory named in the recovery units and the corresponding protected activation records. Run on-demand renewal with the launcher named in the installed renewal service. Changing the package that owns recovery requires a separate review of the recovery worker and transport.

For an enrolled recovery edge on a compatible signed runtime, `--migrate-recovery-credential-layout` moves the existing TLS credentials into the bundled layout. The operation keeps the original approval, HTTPS address, and emergency key. Rerun the command after an interruption to reconcile the same cutover. If verification fails, Sentinel restores the old drop-in and checks its recovery route before reporting rollback. The guided installer can run this check before enabling certificate maintenance.

### Optional host progress bridge

The observer profile is separate from the base service. It requires a compatible Orbis host helper advertising `sentinel-observer.v1` on its existing private capability endpoint. Upgrade and verify that helper before enabling the profile; older helpers keep their existing upgrade path.

The profile files comprise `packaging/sysusers.d/orbis-sentinel-observer.conf`, `orbis-host-observer.socket` and the two service drop-in directories. The sysusers file creates the dedicated `orbis-observer` group. The host socket is root-owned with mode `0660` and this group; Sentinel keeps its dynamic user and uses the group as its primary group. The existing privileged `/run/orbis/host.sock` remains private and is never granted to Sentinel.

Enable the profile only during an idle, verified helper enrollment. Its socket descriptor is passed to the existing host daemon, which owns all privileged records and operations. The observer serves only a fixed capability and sanitized update progress. It cannot invoke update, restart, restore, routing cleanup or other mutation endpoints. Disabling the profile makes Sentinel's progress unavailable while its local service continues to run.

Licensed under the GNU General Public License v3. See [LICENSE](LICENSE).

## Offline capture verification

The root-only `bin/orbis-sentinel-verify` command can verify an existing sealed Orbis core capture while the main Orbis container is unavailable. It uses a locally retained, independently approved recovery image containing the compatible publication worker. The image must be supplied by its immutable `sha256:` image ID; the command never downloads an image.

The command copies only the selected point's encrypted core, encrypted metadata, point record and master key into a private retained workspace. The verification container has no network, a read-only filesystem and input mount, no capabilities, and a separate writable staging directory. It authenticates the encrypted payload and retained image archives using the existing Orbis format. Dashboard previews are not verified by this command.

Run `python3 -I bin/orbis-sentinel-verify --help` for the operator arguments. The scratch directory must already exist, be root-owned mode `0700`, and have protected root-owned ancestors. The checkpoint expectation, owner and creation time must come from the protected supervisor's original capture records. An image ID pins bytes; the supervisor must separately establish that the retained image is trusted and compatible.

Success reports data verification only. It does not start Orbis, restore files, adopt a capture, release a maintenance hold or authorize recovery. Private workspace and container identity records remain for reconciliation. Exit status `2` means verifier cleanup is uncertain; do not repeat the operation until its retained identity record has been reviewed. This command is not yet connected to the recovery UI or capture completion service.

## Protected capture catalog

The `capture_catalog` library retains a capture reservation and its private decryption key before a separately authorized capture drains Orbis. It then publishes an immutable copy of the verified encrypted point, including its selected wallpaper and application icons. A compatible retained image must include the catalog verification worker. Neither reservation nor publication starts a capture or grants permission to change the host.

The catalog requires an existing root-owned `0700` directory on persistent storage, with protected root-owned ancestors. Its backing must be outside every Orbis reset and rollback boundary and must not be exposed through writable Orbis mounts. Reservation requires the trusted source directory; overlapping paths, underlying bind aliases and nested source mounts exposing catalog backing are refused before a key is written. This protects against accidental placement, not another process with host-root or Docker-daemon authority. Installer enrollment and supervisor authorization remain separate requirements.

Reservation and publication use durable atomic directory commits. After a successful commit, a repeated request observes the existing record; unfinished work remains available for inspection. Verification runs against a detached copy using the reserved key, so the original Orbis key directory is unnecessary. The published point contains no raw master key. Catalog listing reports recorded verification with current file-identity checks, avoiding archive reads on every refresh; export and restore must authenticate delivered bytes again.

This library is not yet connected to the local API, automatic capture scheduling, restore activation or the recovery interface. Its data state does not establish lifecycle completion, release maintenance holds or authorize replay after a supervisor restart.

### Host capture custody

`bin/orbis-sentinel-capture` provides a root-only descriptor handoff for an explicitly enrolled host helper. The helper pins the complete protected Sentinel Python bundle, reserves the original key before source draining, then retains the paused source's encrypted draft and selected assets before admitting a capture worker. Keys and draft directories cross the process boundary as read-only file descriptors. Requests contain bindings and paths, never raw key bytes. Capture storage must be separate from the installation, actual backup backing and the controller's writable directory mounts, including separately configured drives.

Drafts use the explicit `retained-unverified` state. Atomic staging and retries preserve the original reservation, preparation and source-hold bindings. Retaining a draft neither authenticates a complete snapshot nor authorizes shutdown, restart, restore, worker replay or maintenance-hold release. The launcher does not expose an HTTP endpoint. Existing installations without an enrolled profile retain their current capture path; enrollment is not yet automatic.

### Independent data publication

The separate `--publication-capability` and root-only `--publish` operation assemble a capture from its retained draft/key and an approved checkpoint descriptor. The host caller must first validate the protected original-source records and successful independent supervisor witness. Local image IDs are exported without pulling or loading images; restricted offline workers authenticate image archives, seal the capture, then independently verify its full encrypted contents and selected preview assets. No worker receives the Docker socket.

A persistent claim precedes external work. Incomplete or uncertain attempts require reconciliation; repeating the command does not repeat them. A successfully committed reply can be recovered by observing the same bound object. The exclusively owned sealed workspace is verified in place and adopted by directory rename, avoiding another full capture copy. Original retained drafts, keys and failure evidence remain private.

This publishes verified data while Orbis is unavailable. It does not complete the capture lifecycle, release holds, start services or restore data. Automatic workflow enrollment, lifecycle settlement, the recovery UI and real application restoration still need integration and verification.

### Publication image preflight

The separate `--image-check-capability` identifies an optional image-check protocol. An enrolled host can use `--check-publication-image` before creating a capture preparation. A restricted container checks the exact publication, sealing, catalog and image-inventory worker capabilities in the approved local image. It receives no host mounts, keys or network access. The image ID must already be independently approved; a capability response does not establish trust.

The new `--reserve-for-publication` operation repeats that check under the catalog lock before reading and retaining the supplied key descriptor. It returns both custody and image-check evidence, allowing a compatible supervisor to bind one publisher before draining the source. Missing workers, malformed replies and uncertain cleanup stop the new path. The original custody capability and `--reserve` operation remain unchanged for older callers and images. Neither image checks nor publisher selection release maintenance holds or authorize replay.

### Verified point transfer

The separate `--export-capability` and root-only `--export-file` operation let a compatible supervisor read one fixed file from a published capture. Requests bind the publication, preparation, source hold and successful terminal witness. Export checks the recorded object and file identities, hashes the delivered bytes, and checks the pinned catalog again. Raw keys and arbitrary paths cannot be exported.

Stdout contains only the requested file. Its bytes remain provisional until the process exits successfully; a receiver must discard incomplete or failed output. The Orbis host bridge also withholds the final chunk until Sentinel exits successfully and its protected publication records are rechecked. Transfers neither restore data nor release maintenance holds. Automatic capture handoff and recovery UI integration remain separate work.
