# Architecture

## Firewall mode

### Hook mode

Uses OCI hooks to apply per-container nftables rules inside the container's own
network namespace. Each container gets an isolated firewall. Works with pasta
(rootless default) and slirp4netns.

Lifecycle: `Shield.pre_start()` verifies the setup-installed global hooks, resolves DNS
(on every tier but `dnsmasq-live`, into `resolved.ips`), pre-generates the complete nft
ruleset to `ruleset.nft`, and returns podman args with annotations. On each container start, the OCI hook
reads `state_dir` from annotations, applies the pre-generated `ruleset.nft` inside
the container's network namespace, and optionally starts a per-container *dnsmasq*
instance.  Gateway addresses are baked into the ruleset at generation time — no
runtime `/proc` discovery.

## Allowlisting

Allowlists are `.txt` files in the unified `+`/`-` policy grammar, one entry
per line — domain names or raw IP/CIDRs, optionally `:port`, plus the
`+localhost:PORT` host-service grant. Lines starting with `#` are comments.

Bundled profiles use domain names because they're stable across IP rotations and
easy to audit. DNS resolution uses the best available tier:

1. **dnsmasq-live** (preferred) — a per-container dnsmasq instance is started by
   the OCI hook with `nftset=` config entries (one per domain, targeting
   `t40_project_allow_v4` and `t40_project_allow_v6`), automatically populating the
   nft project-allow sets on every resolution at runtime, before the reply reaches
   the workload. No pre-resolution at launch (`cache-size=0`). Handles IP rotation
   without manual intervention. Container DNS is redirected to the per-container
   dnsmasq (`127.0.0.1`, or a link-local address under krun) via a `resolv.conf`
   volume mount.
2. **dnsmasq-static** — the same dnsmasq without nftset support: it serves the
   query log and the deny sinkholes, while the sets are seeded as on the next tier.
3. **lookup** — pre-start `dig +short A/AAAA` (or `drill`) resolution; IPs cached
   in `resolved.ips` with `st_mtime`-based freshness (default 1 hour).
4. **getent** — fallback when `dig` is also absent.

`detect_dns_tier()` selects the tier automatically based on available binaries,
dnsmasq compile-time nftset support, and whether an enforcing AppArmor profile
confines dnsmasq away from the state directory (see [AppArmor](apparmor.md)).
The [DNS tiers](guide/modes.md#dns-tiers) table lists what each provides.

### Bundled profiles

| Profile | Contents |
|---------|----------|
| `base.txt` | OS repos (Ubuntu, Debian, Fedora, Alpine), NTP, OCSP/CRL |
| `dev-standard.txt` | GitHub, Docker Hub, PyPI, npm, crates.io, Go proxy, GitLab |
| `dev-python.txt` | PyPI, conda-forge, readthedocs |
| `dev-node.txt` | npm, Yarn, jsDelivr, unpkg |
| `nvidia-hpc.txt` | CUDA toolkit, NGC, NVIDIA repos |

Users can add custom profiles in `$XDG_CONFIG_HOME/terok/shield/profiles/`.

## Persistent deny

Operator deny decisions must survive `shield up` and container restarts.
The mechanism:

- `policy/live` — a per-container runtime overlay in `state_dir`; every
  runtime allow/deny upserts a `+target` / `-target` line here, and a later
  verdict flips an earlier one for the same target rather than stacking.
  Authored (non-runtime) denies live in `policy/20-security-deny`.
- Denied IPs also go into dedicated nft deny sets (`t20_security_deny_v4` /
  `t20_security_deny_v6`), rejected and logged with the `DENIED` prefix; the
  deny sets are enforced even in the DOWN posture (`shield down`); only
  DISENGAGED (`shield down --disengage`) lifts them, together with every
  range reject
- On deny: upsert `-target` into `policy/live`, then swap the
  `t20_security_deny` set for the bundle's denies
- On allow: refuse outright when the security tier refuses the target (by
  name, by a domain above it, or by any address it resolves to — see *Tier
  authority* below), or when a denied range holds one of its addresses — on a
  stopped container, a denied name too; otherwise add to the untimed t40 set
  and swap `t20_security_deny` for the bundle's denies without the target's
  addresses, in one transaction, and upsert `+target` into `policy/live`
  (flipping any prior deny of the same target).  A stopped container gets the
  `policy/live` upsert and the files that its next start applies.
- On allow of a target in a private range: grant nothing.  When `policy/live`
  holds the operator's own deny of the target, drop that deny from the overlay
  and its addresses from the `t20_security_deny` set, unless another deny still
  holds them; otherwise refuse.  A private address opens through a pinned
  project allow or a t10 override, never through the allow sets.
- On every rebuild: seed t40 from the policy and runtime overlay. Only
  `dnsmasq-live` has learned addresses to carry across a change of posture.
  A policy reload discards them.

Policy composition happens in `state.py` (`StateBundle.read_effective_ips()`)
before ruleset generation; `nft/rules.py` receives a flat IP list with denied
entries already subtracted.

### Tier authority

The `t20_security_deny` set carries two kinds of deny that look alike in the
kernel: the security tier (`policy/20-security-deny` — vault-relayed provider
hosts the orchestrator denies direct egress to) and the operator's runtime
denies (`-` lines in `policy/live`).  A live allow may lift the second kind,
never the first: the only way past the security tier is a t10 override,
authored with a reason and an expiry.  Shield keeps the two apart all the way
down — the security tier's names resolve into `deny_resolved.ips`, the
overlay's denied names into `live_deny_resolved.ips` — so every address in the
set still says which kind put it there.  Both caches keep one line per name,
and a name that answers nothing at a refresh keeps the addresses it had: one
timed-out lookup must never drop a vault host's addresses out of the set.

`Shield.allow` settles tier authority before anything changes.  It resolves the
target, then refuses it with a typed `SecurityTierRefusal` when the security
tier names it, names a domain above it, or holds one of its addresses — all or
nothing, so a name that merely shares an address with a vault host (a CDN
front) is refused whole, the message naming the shared address.  On the DNS
tiers without dnsmasq nothing sinkholes a vault host's name, so the container
can reach an address the cached resolution never saw; there the security
names are re-resolved for the check first.  `allow_ip` repeats the
address check against the bundle as defence in depth.

### IP normalization

`safe_ip()` normalizes all IPs to their canonical string form via
`ipaddress.ip_address()` / `ip_network()`. This ensures string comparisons
across state files are reliable regardless of input notation (e.g.
`2001:0db8::1` and `2001:db8::1` both normalize to `2001:db8::1`).

### State bundle layout

```text
{state_dir}/
├── policy/                        # v15 tiered +/- policy, one file per tier set
│   ├── 10-override                #   → nft set t10_override      (break-glass allow, above the deny)
│   ├── 20-security-deny           #   → nft set t20_security_deny (vault hosts + operator deny)
│   ├── 30-provider-allow          #   → nft set t30_provider_allow (provider egress + curated lists)
│   ├── 40-project-allow           #   → t40 (the operator's own allows: git remote + custom; the tier that pins)
│   └── live                       #   runtime allow/deny overlay (folded into its owning tiers)
├── resolved.ips                   # derived: resolved allow IPs (the t40 set seed; every tier but dnsmasq-live)
├── override_resolved.ips          # derived: one line per t10 override name, with the addresses it resolved to
├── project_resolved.ips           # derived: one line per t40 project name, with the addresses it resolved to (the pinned-allow seed)
├── deny_resolved.ips              # derived: one line per security-tier name, with its addresses (t20 seed; never lifted by a live allow)
├── live_deny_resolved.ips         # derived: one line per policy/live denied name, with its addresses (t20 seed; the operator's to lift)
├── ruleset.nft                    # pre-generated nft ruleset (gateways baked in; overrides that never expire)
├── override.expiry                # derived: expiring override addresses + absolute deadlines (the hook times them)
├── upstream.dns                   # persisted upstream DNS address
├── dns.tier                       # persisted active DNS tier
├── network.mode                   # rootless network mode (pasta/slirp4netns)
├── network.gateways               # slirp4netns: the IPv4 and IPv6 gateways the container launched with
├── loopback.ports                 # per-container host-loopback TCP ports
├── audit.enabled                  # creation-time audit flag; the NFLOG reader honours it
├── dnsmasq.conf                   # generated dnsmasq configuration (dnsmasq tiers)
├── dnsmasq.command                # launch command, resolved on each start
├── dnsmasq.pid                    # dnsmasq PID (dnsmasq tiers)
├── dnsmasq.bin                    # live dnsmasq identity (cleanup only)
├── dnsmasq.log                    # dnsmasq query log (for `shield watch`)
├── resolv.conf                    # bind-mounted over /etc/resolv.conf (every tier)
├── container.id                   # podman container ID (short, 12-char hex)
└── audit.jsonl                    # per-container audit log
```

`terok-shield setup` installs global hooks under `<state_root>/shield/hooks`
and registers them in `containers.conf`. Task preparation writes only its state
bundle, so bare Podman starts and restarts retain protection.

### Override expiry

A t10 override line may carry `%expires=<date>` (valid through that day, host
local time) or an ISO timestamp. Expiry is enforced by the kernel: the
`t10_override` sets carry the `timeout` flag, and each override address is
added with `timeout <seconds>s` — the seconds left until its override runs
out. Each override carries its own expiry, so the override cache is keyed by
name: an address takes the expiry of the name that resolved to it, the latest
one when several did, and none when any of them never expires. An address
inside an override range is left to the range (nft refuses overlapping
intervals in one transaction).

Authoring (`pre_start`, `refresh`) drops overrides that already ran out
(`override_expired` in the audit log). `ruleset.nft` carries only the
overrides that never expire, because it is replayed verbatim at every start;
the expiring ones go to `override.expiry` as `<address> <deadline>` lines, and
the OCI hook appends them to the ruleset's transaction with the seconds left at
that moment. `shield up` / `down` re-seed t10 the same way from the bundle, and
the live `Shield.override()` swaps the whole set in one transaction — a flush
plus the new elements — so every element takes its current timeout.  The DNS
plane trails the kernel: a running dnsmasq keeps the sinkhole punch-through it
loaded for an override's name, so every `shield up` / `down` compares the
dnsmasq config the policy calls for now with the one on disk and relaunches
dnsmasq when they differ — an expired override's name stops resolving there.

### Pinned names: the rotation risk

`RotationRisk` (in `state.py`) is computed on read from the recorded DNS tier
and the effective policy: the allowlisted names a tier without live DNS pins
(`allow`), the denied names `lookup` / `getent` pin with no dnsmasq to sinkhole
them (`deny`), and the override names every tier pins (`override`). IP and CIDR
entries and the stable local names (`localhost`, `*.localhost`,
`host.containers.internal`) are never listed. `RotationRisk.lines(posture)`
words it per posture. `HookMode` records it as audit `note`s at authoring, on
`shield_up` and on a plain `shield_down`; the CLI verbs print it to stderr; and
`recorded_rotation_risk(state_dir)` reads it for an orchestrator. On the tiers
that pin names, `shield_up` / `shield_down` first re-resolve every cache older
than an hour or than the policy files (best-effort, never forced).

Hooks use setup's isolated Python and require no installed terok packages. Host
tools follow the current PATH; runtimes that omit PATH use a setup-captured search
path. Setup receipts detect package/interpreter changes and missing artifacts.

### Data flow diagrams

**`deny_ip` flow:**

```text
deny_ip(container, ip)
│
├── safe_ip(ip)                 validate + normalize
│
├── upsert -ip into policy/live (flips any prior allow; deny
│                                decisions stick across restarts)
│
├── rewrite ruleset.nft         what a plain start replays
│
└── nft: swap the deny set      flush t20_security_deny_v4/v6 and seed them
    │                           from the bundle, in one transaction
    └── refused → RuntimeError  unless the container is stopped or in
                                quarantine: the deny is on record, not in force
```

The deny set sits above every allow set, so an allowed address stays in its
set and is refused all the same. `deny_domain` does the same with a name and
all its addresses at once, so a running container takes a whole deny or none
of it.

**`allow_ip` flow:**

```text
allow_ip(container, *ips)
│
├── safe_ip(ip)                 validate + normalize every address
│
├── one in the security tier?   literal t20 entry or deny_resolved.ips
│   └── yes → SecurityTierRefusal  (nothing changes: break-glass only)
│
├── one in a denied range?      a "-" range in policy/live
│   └── yes → ShieldRefusal     (nothing changes: allow the range)
│
├── nft, in one transaction:    all addresses or none
│   │   add element             t40_project_seed on dnsmasq-live,
│   │                           t40_project_allow elsewhere
│   │   swap the deny set       flush t20_security_deny_v4/v6 and seed them
│   │                           with the bundle's denies, without ips
│   │
│   ├── "interval overlaps"     one more transaction: flush that t40 set and
│   │                           seed it from the bundle and ips, same swap
│   └── refused → ExecError     (nothing changes, every deny stays)
│
├── upsert +ip into policy/live (for every address; flips any prior deny)
│
└── rewrite ruleset.nft         what a plain start replays
```

**`shield_up` (effective IP merge):**

```text
StateBundle.read_effective_ips()
│
├── resolved.ips             literal allow IPs + resolved
│                            allow-domains (every tier but dnsmasq-live)
│
├── composed policy/ tiers   current literal allow IPs from the
│   + policy/live overlay    tier files folded with the +/- overlay
│                            │
│                            ▼
│                 union (dedup, resolved-first)
│
├── read_denied_ips()        security-deny tier + overlay denies
│                            │
│                            ▼
│                         deny sets
│
└── effective = allowed − denied
         │
         ▼
  add_elements_dual()       flat IP list to nft
  (nft/rules.py boundary)   (denied IPs already subtracted;
                             deny sets repopulated from composed denies)
```

The OCI hook does not merge at start time — it applies the pre-generated
`ruleset.nft`, which `pre_start()` built from the same effective-IP merge.

## Audit logging

### JSON-lines lifecycle logs

Each container has its own audit log at `{state_dir}/audit.jsonl`. Every
lifecycle step logs a separate entry — actions are `setup`, `allowed`,
`denied`, `shield_up`, `shield_down`, and `shield_quarantine`:

```json
{"ts":"...","container":"myproj-1","action":"setup","detail":"profiles=dev-standard"}
{"ts":"...","container":"myproj-1","action":"allowed","dest":"93.184.216.34","detail":"target=example.com"}
{"ts":"...","container":"myproj-1","action":"shield_down","detail":"disengaged=True"}
```

Audit logging is best-effort — write failures are logged as warnings and
ignored to avoid blocking container operations.

The per-container NFLOG reader appends the workload's side of the story: one
line per destination per 30 seconds for each terminal refusal (`blocked`, also
raised as a clearance prompt), window accept (`bypass`), accept the DOWN
postures made only because the shield is down (`down`), and refusal by the
t20 deny set (`security_deny`) or a range floor (`private_range`). It matches
log prefixes exactly, never by substring, so a future prefix cannot pass for
the one action that prompts. A container created with audit disabled records
`false` in its bundle's `audit.enabled`, and its reader then writes nothing —
the prompts still flow. `harvest` reads these lines back, classifying each
target by destination against the bundle's tiers.

### Kernel per-packet logs

nftables rules log per-packet events via NFLOG (`log group 100`) — written
to the kernel log and delivered over netlink to userspace consumers
(`terok-shield watch`, the per-container NFLOG reader):

- `TEROK_SHIELD_ALLOWED:` new connections accepted by an allow tier (t10, the pinned allow, t30, t40) in
  any posture, logged and counted (not rate-limited -- established traffic is
  accepted earlier in the chain)
- `TEROK_SHIELD_DENIED:` traffic rejected by the t20 deny set (the security tier's
  vault-relayed hosts and the operator's runtime denies)
- `TEROK_SHIELD_PRIVATE:` traffic rejected by a range floor: the t00 hard-deny floor
  (IPv4 link-local including IMDS, IPv6 link-local, the AWS IPv6 IMDS, and under
  slirp4netns the gateway — the host's own loopback — past the preamble's ports)
  or the t20 private ranges (RFC 1918, RFC 6598, RFC 4193)
- `TEROK_SHIELD_BLOCKED:` traffic rejected by the terminal default-deny rule (unclassified),
  or dropped in quarantine
- `TEROK_SHIELD_BYPASS:` traffic accepted through the timed bypass window
- `TEROK_SHIELD_DOWN:` new connections accepted only because the shield is down (DOWN or
  DISENGAGED posture) -- the allow tiers log `ALLOWED` ahead of it, so it marks
  only what UP would have refused

## Public API

The package exports a `Shield` facade class for integration with
[terok](https://github.com/terok-ai/terok):

```python
from pathlib import Path
from terok_shield import Shield, ShieldConfig

shield = Shield(ShieldConfig(state_dir=Path("/path/to/state")))
```

| Method | Purpose |
|--------|---------|
| `pre_start(container, profiles)` | Verify setup, resolve DNS, return extra podman args |
| `reload(container, profiles)` | Author the bundle again from the caller's tiers, every name resolved afresh, and rebuild a running container's ruleset from it in the posture it holds when the rebuild takes the container's lock; the allow sets hold the policy's seeds alone, because the rebuild carries no learned address across, and an open bypass window keeps the time it had left. A quarantine that lands meanwhile holds: nft refuses the rebuild as a whole on a quarantined table, and the reload returns `QUARANTINE`. Returns the posture (`OFFLINE`: the policy waits for the next start); raises `RuntimeError` for a ruleset it does not recognise, checked before anything changes and again before the rebuild, for a rebuild that fails, and, once the ruleset is rebuilt, for a dnsmasq that did not take the new config (none runs, or it does not restart). A reload undoes nothing: a failed rebuild and a failed dnsmasq both say that the bundle holds the new policy and that a restart of the container applies it. A reload that fails is audited as `reload_failed`, with its error |
| `allow(container, target)` | Allow a domain/IP — live on a running container, recorded for the next start on a stopped one; returns an `AllowResult`; raises `ShieldRefusal` for an allow that it refuses with nothing changed (`SecurityTierRefusal` for a security-tier target, `PrivateRangeRefusal` for one in a private range), and `ValueError` for a target with a port |
| `override(container, target, expires, *, reason)` | Break glass on a running container: a t10 element kernel-timed to the end of *expires*, its non-empty *reason* recorded on the tier and audited when the kernel takes it; never the hard-deny floor or the host's own loopback |
| `revoke_override(container, target)` | End an override still in force before its expiry, a live grant or an authored one: the tier entry first, then the replayed `ruleset.nft` / `override.expiry`, then one t10 swap; returns an `OverrideRevocation` (addresses closed, addresses another override keeps open, whether the container was running); raises when none is in force |
| `deny(container, target)` | Deny a domain/IP, all its addresses or an error; a denied name loses its project pins on every tier and is also sinkholed on the `dnsmasq-*` tiers; raises `ValueError` for a target with a port |
| `down(container, container_id, *, disengaged=False)` | Switch to DOWN: accept and log; keep the hard-deny floor, the security-deny set, the private-range reject, and the reject of DNS past the forwarder. `disengaged=True` enforces nothing |
| `up(container, container_id)` | Restore deny-all mode |
| `quarantine(container)` | Total network blackout (drop all, log dropped traffic) |
| `state(container)` | Query container shield state (`QUARANTINE`, `UP`, `DOWN`, `DISENGAGED`, `OFFLINE`, `ERROR`) |
| `inspect(container)` | Posture and, in UP, the bypass window's seconds left, as a `ShieldReading`, from one `nft -T` listing |
| `bypass(container, duration)` | Open the timed window and return the duration granted — UP only: any other posture raises, since no other chain reads the window set |
| `bypass_off(container)` | Close the timed window now, with no posture check: it flushes the window set in any ruleset that declares one — UP, DOWN, DISENGAGED, and an `ERROR` ruleset that still does — and raises where none is declared (`QUARANTINE`, `OFFLINE`) |
| `bypass_remaining(container)` | Whole seconds left on the timed window, counted in UP only. Outside UP it returns `None` whatever the window set holds, so there it says nothing about the window — an `ERROR` ruleset may still hold one, which `bypass_off` closes |
| `rules(container)` | Return current nft ruleset for a container |
| `harvest()` | Read the audit log back as a `HarvestReport`: one entry per target the workload reached for, each with the tier in its way and its remedies, plus whether audit was on |
| `resolve(*, force=False)` | Re-resolve the authored policy into its resolution caches; rewrites no tier |
| `status()` | Return mode, available profiles, audit config |
| `check_environment()` | Probe podman/hooks/DNS-tier health for consumers |
| `preview(*, down=False, disengaged=False)` | Show ruleset that would be applied |

`container_id` on `up` / `down` is the full podman UUID; it routes the
best-effort shield_up/shield_down hub events to the supervisor's
per-container socket.

Module-level readers need no `Shield` and no running container — they read the
bundle: `recorded_dns_tier(state_dir)`, `recorded_container_id(state_dir)` and
`recorded_rotation_risk(state_dir)`.

`ShieldConfig` is a frozen dataclass with required `state_dir: Path` and
optional mode, default profiles (empty: no profile applies), loopback ports, profiles dir, audit
settings, and container runtime category (`ShieldRuntime`). The library
never reads environment variables or config files — all configuration
comes from the caller.

terok imports terok-shield as a library dependency and calls the Python API
directly — never the CLI.

## Module structure

| Module | Role |
|--------|------|
| `__init__.py` | `Shield` public API facade + lazy re-exports |
| `nft/rules.py` | `RulesetBuilder` — ruleset generation, input validation, verification |
| `nft/constants.py` | Shared literals (`NFT_TABLE`, private ranges, log prefixes) — no logic |
| `config.py` | `ShieldConfig`, `ShieldMode`, `ShieldState`, `ShieldRuntime`, `DnsTier`, `ShieldModeBackend` protocol, annotation constants |
| `state.py` | `StateBundle` — per-container state bundle layout, effective IP merging |
| `hooks/mode.py` | `HookMode` strategy (OCI hooks, per-container netns, dnsmasq lifecycle) |
| `hooks/install.py` | Hook installation — entrypoints, JSON descriptors, `containers.conf` patch |
| `hooks/reader_install.py` | NFLOG reader resource installer |
| `dns/resolver.py` | DNS resolution via `dig` / `getent`, file-based caching |
| `dns/dnsmasq.py` | dnsmasq config generation, reload, domain add/remove |
| `dns/apparmor.py` | AppArmor confinement probe + DNS tier selection |
| `profiles.py` | Profile loading and composition |
| `audit.py` | JSON-lines audit logging (single file per container) |
| `run.py` | Subprocess wrappers (`nft`, `nsenter`, `dig`, `podman`) |
| `validation.py` | Input validation (container names, allowlist entries) |
| `util.py` | Small shared utilities |
| `paths.py` | Host-wide paths and filenames (hook entrypoint name, reader script path) |
| `podman_info/` | `podman info` parsing, hooks-dir discovery, network mode/gateways |
| `commands.py` | Command registry — subcommand definitions, metadata, and reusable handlers |
| `cli/main.py` | Standalone CLI entry point + config construction from env/YAML |
| `watch.py`, `watchers/` | `terok-shield watch` — DNS-log / audit-log / NFLOG event streams |
| `resources/nft_hook.py` | Stdlib-only OCI hook script — applies `ruleset.nft`, manages dnsmasq |
| `resources/reader_hook.py`, `resources/nflog_reader.py` | Bridge hook + per-container NFLOG reader |
| `resources/_oci_state.py` | Shared stdlib-only ballast imported by the hook scripts |

Module boundaries are enforced by [tach](https://github.com/gauge-sh/tach)
(`tach.toml`). `nft/rules.py` may only import from `nft/constants.py` and stdlib.
