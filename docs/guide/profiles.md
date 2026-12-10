# Allowlist Profiles

Profiles are `.txt` files that list the domains and IPs a container is allowed
to reach. terok-shield ships with several bundled profiles and supports custom
user-defined ones.

## Bundled profiles

| Profile | Contents |
|---------|----------|
| `base` | DNS roots, NTP, OCSP, OS package repos (Ubuntu, Debian, Fedora, Alpine) |
| `dev-standard` | GitHub, GitLab, Docker Hub, GHCR, PyPI, npm, crates.io, Go proxy |
| `dev-python` | Conda, Read the Docs, Python docs |
| `dev-node` | Yarn, jsDelivr, unpkg, CDN resources |
| `nvidia-hpc` | CUDA downloads, NGC registry, NVIDIA drivers |

No profile applies unless you name one. You can see all available profiles with:

```bash
terok-shield status
```

## Profile file format

Each profile is a plain text file in the unified policy grammar: one entry
per line, prefixed with `+` (allow). A target is a domain (optionally
`*.`-prefixed for every subdomain), an IP address or CIDR, with an optional
`:port`. Comments start with `#`. The prefix is mandatory — a bare line is
rejected at launch. Capitals in a target do not matter, as in DNS:
`+API.Example.com` allows the host `api.example.com`.

```text
# My project's API servers
+api.example.com
+*.cdn.example.com

# Static IP for internal service
+203.0.113.10
+10.0.0.5/32

# One port of one host
+build.example.com:22
```

A profile only allows. The grammar also has a `-` (deny) prefix, and a line
with it is valid in a profile, but the shield does not apply it: the line is
read and dropped, and it refuses nothing. To refuse a host, use
[`deny`](cli.md#deny) on the container.

The reserved target `localhost` is a host-service grant: `+localhost:PORT`
opens the host machine's own `localhost:PORT` to the container, which reaches
it as `host.containers.internal:PORT`. The port is accepted in the ruleset
preamble, above every deny tier, so a local model server or database stays
reachable while the rest of the host and the internet remain blocked.

```text
# llama.cpp on the host
+localhost:9931
```

!!! note "Private-range addresses and ports in profiles"
    An entry that names a private address like `10.0.0.5/32` (RFC 1918, or a
    ULA address, RFC 4193), resolves to one, or carries a port is **pinned**.
    The shield resolves it on the host at launch. An entry with a port
    opens that port alone, TCP and UDP, on exactly the addresses it found.
    An entry without a port is pinned for its private addresses only: every
    port of the private addresses it found is open, and its public addresses
    stay an ordinary allow, which the `dnsmasq-live` tier keeps filling from
    DNS. Each pin is recorded in the audit log as `pinned`. A port on a
    wildcard or on a subnet stops the launch. See
    [the pinned allow](../security.md#the-pinned-allow).

## Custom profiles

To create a custom profile, place a `.txt` file in your profiles directory:

```bash
mkdir -p ~/.config/terok/shield/profiles

cat > ~/.config/terok/shield/profiles/my-project.txt << 'EOF'
# APIs my project needs
+api.example.com
+webhooks.example.com

# Static infrastructure
+203.0.113.10
EOF
```

Custom profiles appear alongside the bundled ones:

```bash
terok-shield status
# Available profiles: base, dev-node, dev-python, dev-standard, krun_guest, my-project, nvidia-hpc
```

### Overriding bundled profiles

If you create a custom profile with the same name as a bundled one
(e.g. `~/.config/terok/shield/profiles/dev-standard.txt`), your version
takes precedence. The bundled version is ignored.

## Using profiles

### At container start

Specify profiles with the `--profiles` flag:

```bash
# One profile
terok-shield run my-container --profiles dev-standard -- alpine:latest sh

# Multiple profiles (comma-separated)
terok-shield run my-container --profiles dev-standard,dev-python,my-project \
  -- alpine:latest sh
```

DNS resolution happens automatically. On `dnsmasq-live` domains are resolved
per query at runtime; on every other tier they are resolved at launch and
cached in the container's `resolved.ips` file (default freshness: 1 hour), and
a wildcard entry such as `*.example.com` stops the launch, because nothing
resolves it there. See [DNS tiers](modes.md#dns-tiers).

### Pre-resolving DNS

You can also re-resolve a prepared container's DNS separately, for debugging
or to inspect the resolved IPs. `resolve` refreshes the container's resolution
caches from the policy it launched with and rewrites no policy:

```bash
terok-shield resolve my-container
terok-shield resolve my-container --force   # re-resolve even when the cache is fresh
```

### Default profiles

`default_profiles` in `~/.config/terok/shield/config.yml` names the profiles
that apply when a command does not pass `--profiles`. The list is empty unless
you set it:

```yaml
default_profiles:
  - dev-standard
  - dev-python
  - my-project
```

## Profile composition

When multiple profiles are specified, their entries are merged with
deduplication (first occurrence wins). This lets you layer profiles —
for example:

```bash
terok-shield run my-container \
  --profiles base,dev-standard,dev-python,my-project \
  -- alpine:latest sh
```

Each profile must be listed explicitly. There is no implicit inclusion —
if you want `base` infrastructure domains, include `base` in the list.
