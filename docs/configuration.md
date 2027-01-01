# Configuration

This chapter describes all configuration options in `config.yaml`. You can download a reference file with all
configuration properties as [YAML](config.yml). A matching [JSON schema](config.schema.json) is also available for
editor autocomplete and validation (see [Editor support and validation](#editor-support-and-validation)).

??? example "reference configuration file"

    ```yaml
    --8<-- "config.yml"
    ```

## Editor support and validation

Blocky ships a [JSON schema](https://raw.githubusercontent.com/0xERR0R/blocky/main/docs/config.schema.json)
generated from its configuration types. Editors with the
[YAML Language Server](https://github.com/redhat-developer/yaml-language-server)
(for example VS Code with the *YAML* extension) use it for autocomplete,
inline documentation and validation. Add this modeline to the top of your
`config.yml`:

```yaml
# yaml-language-server: $schema=https://raw.githubusercontent.com/0xERR0R/blocky/main/docs/config.schema.json
```

The same schema is used by `blocky validate`, which reports unknown keys and
invalid values with their field path. Schema validation is a structural
first pass; blocky still performs its full semantic checks when loading the
configuration.

## Multiple configuration files

Instead of a single file, `--config` can point to a **folder**. Blocky then loads every `*.yml` and `*.yaml`
file in that folder (subfolders included) and merges them into one configuration:

- Files are applied in **lexical (alphabetical) path order** — use number prefixes like `00_base.yml`,
  `10_local.yml` to make the order explicit. Blocky logs the merge order at startup.
- **Mappings merge recursively**: keys from later files are added; keys present on both sides merge field by
  field.
- **Everything else is replaced**: when several files set the same scalar or list, the last file wins,
  wholesale. Lists are never concatenated.
- Duplicate keys *within one file* are still an error, and each file must be valid YAML on its own
  (YAML anchors and aliases work within a file, but not across files). A file may contain multiple
  `---`-separated documents; they merge in document order, like separate files.

!!! example

    `config/00_base.yml` — checked into your repo:

    ```yaml
    upstreams:
      groups:
        default:
          - 9.9.9.9
      strategy: parallel_best
    ```

    `config/10_local.yml` — host-specific overlay:

    ```yaml
    upstreams:
      groups:
        192.168.0.0/16:
          - 1.1.1.1
    ```

    Effective configuration:

    ```yaml
    upstreams:
      groups:
        default:
          - 9.9.9.9
        192.168.0.0/16:
          - 1.1.1.1
      strategy: parallel_best
    ```

## Basic configuration

| Parameter          | Type                | Mandatory | Default value | Description                                                                                                |
| ------------------ | ------------------- | --------- | ------------- | ---------------------------------------------------------------------------------------------------------- |
| certFile           | path                | no        |               | Path to cert and key file for SSL encryption (DoH and DoT); if empty, self-signed certificate is generated |
| keyFile            | path                | no        |               | Path to cert and key file for SSL encryption (DoH and DoT); if empty, self-signed certificate is generated |
| minTlsServeVersion | string              | no        | 1.2           | Minimum TLS version that the DoT and DoH server use to serve those encrypted DNS requests                  |
| connectIPVersion   | enum (dual, v4, v6) | no        | dual          | IP version to use for outgoing connections (dual, v4, v6)                                                  |

!!! example

    ```yaml
    minTlsServeVersion: 1.1
    connectIPVersion: v4
    ```

## Ports & addresses configuration

All values in this section are optional.

| Parameter     | Type                  | Default value | Description                                                                                                                                       |
|---------------|-----------------------|---------------|---------------------------------------------------------------------------------------------------------------------------------------------------|
| ports.dns     | One or more [IP]:Port | 53            | Listen address for DNS (TCP and UDP). Example: `53`, `:53`, `192.168.0.1:53`, `[53, "[::1]:53"]`                                                  |
| ports.tls     | One or more [IP]:Port |               | Listen address for DoT (DNS-over-TLS). Example: `83`, `:853`, `192.168.0.1:853`, `[853, "[::1]:853"]`                                             |
| ports.http    | One or more [IP]:Port |               | Listen address for HTTP used for prometheus metrics, pprof, REST API, DoH... Example: `4000`, `:4000`, `192.168.0.1:4000`, `[4000, "[::1]:4000"]` |
| ports.https   | One or more [IP]:Port |               | Listen address for HTTPS used for prometheus metrics, pprof, REST API, DoH... Example: `443`, `:443`, `192.168.0.1:443`, `[443, "[::1]:443"]`     |
| ports.dohPath | string                | /dns-query    | URL path for DoH queries.                                                                                                                         |
| ports.freeBind | bool                 | false         | Allow binding the DNS/DoT listeners to addresses not yet assigned to an interface (Linux only, via `IP_FREEBIND`; e.g. Tailscale/WireGuard/VRRP). No effect on wildcard binds; ignored with a warning on non-Linux. |
| ports.proxyProtocol | list | _empty_ | TCP listener families (any of `dns`, `http`, `https`, `tls`) that must require a HAProxy PROXY protocol header. Enable only when the listener is reachable only through a trusted proxy. |

!!! example

    ```yaml
    ports:
      dns: 53
      tls: [853, "[::1]:853"]
      http:
        - 80
        - 4000
      https: 443
      dohPath: /my-custom-dns-query
      proxyProtocol:
        - https
        - tls
    ```

A client that pads its query over DoT or DoH (the EDNS Padding option,
[RFC 7830](https://www.rfc-editor.org/rfc/rfc7830)) gets a padded reply: Blocky pads it to a multiple of 468 octets
([RFC 8467 §4.1](https://www.rfc-editor.org/rfc/rfc8467#section-4.1)). Over DoT the padded reply stays within the
payload size that the query advertises ([RFC 7830 §4](https://www.rfc-editor.org/rfc/rfc7830#section-4)): where the
next multiple of 468 is beyond that size the reply is padded up to it, and a reply that has no room for the option is
not padded. Over DoH that size is ignored ([RFC 8484 §6](https://www.rfc-editor.org/rfc/rfc8484#section-6)). Replies
over plain DNS are not padded, and neither are replies over DoH when the request reached Blocky over plain HTTP, for
example behind a proxy that ends TLS ([RFC 7830 §6](https://www.rfc-editor.org/rfc/rfc7830#section-6)).

## Logging configuration

All logging options are optional.

| Parameter           | Type                                   | Default value | Description                                                                                                                                       |
| ------------------- | -------------------------------------- | ------------- | ------------------------------------------------------------------------------------------------------------------------------------------------- |
| log.level           | enum (trace, debug, info, warn, error) | info          | Log level                                                                                                                                         |
| log.format          | enum (text, json)                      | text          | Log format (text or json).                                                                                                                        |
| log.target          | enum (stdout, stderr, syslog)          | stdout        | Where log entries are written. `syslog` logs each entry at the priority matching its level.                                                       |
| log.syslog.network  | string                                 |               | Empty for the local syslog socket, otherwise `udp` or `tcp`.                                                                                      |
| log.syslog.address  | string                                 |               | `host:port` of the syslog server. Requires `network`.                                                                                             |
| log.syslog.tag      | string                                 | blocky        | Tag each entry is logged under.                                                                                                                   |
| log.syslog.facility | enum (daemon, user, local0-local7)     | daemon        | Syslog facility.                                                                                                                                  |
| log.timestamp       | bool                                   | true          | Log timestamps (true or false).                                                                                                                   |
| log.privacy         | bool                                   | false         | Obfuscate log output (replace all alphanumeric characters with \*) for user sensitive data like request domains or responses to increase privacy. |

!!! example

    ```yaml
    log:
      level: debug
      format: json
      timestamp: false
      privacy: true
    ```

!!! example "logging to syslog"

    ```yaml
    log:
      target: syslog
      syslog:
        tag: blocky
        facility: daemon
    ```

    Entries are mapped to syslog priorities: `error` to `err`, `warn` to `warning`,
    `info` to `info`, `debug` and `trace` to `debug`, and `fatal` and `panic` to `crit`.
    Each record carries the message alone: syslog supplies the timestamp and the
    severity itself, so `log.timestamp` is ignored and the level is not repeated in
    the text. Use `format: json` if you want the level in the message as well.
    Only the server logs to syslog: CLI commands such as `blocky query` still print
    to the terminal.

## Init Strategy

A couple of features use an "init/loading strategy" which configures behavior at Blocky startup.
This applies to all of them. The default strategy is blocking.

| strategy    | Description                                                                                                                                                     |
| ----------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| blocking    | Initialization happens before DNS resolution starts. Any errors are logged, but Blocky continues running if possible.                                           |
| failOnError | Like blocking but Blocky will exit with an error if initialization fails.                                                                                       |
| fast        | Blocky starts serving DNS immediately and initialization happens in the background. The feature requiring initialization will enable later on (if it succeeds). |

## Upstreams configuration

| Parameter               | Type                                 | Mandatory | Default value | Description                                    |
| ----------------------- | ------------------------------------ | --------- | ------------- | ---------------------------------------------- |
| upstreams.groups        | map of name to upstream              | yes       |               | Upstream DNS servers to use, in groups.        |
| upstreams.init.strategy | enum (blocking, failOnError, fast)   | no        | blocking      | See [Init Strategy](#init-strategy) and below. |
| upstreams.strategy      | enum (parallel_best, random, strict) | no        | parallel_best | Upstream server usage strategy.                |
| upstreams.timeout              | duration                             | no        | 2s            | Upstream connection timeout.                          |
| upstreams.userAgent            | string                               | no        |               | HTTP User Agent when connecting to upstreams.         |
| upstreams.quic.maxIdleTimeout  | duration                             | no        | 30s           | QUIC maximum idle timeout before closing connection.  |
| upstreams.quic.keepAlivePeriod | duration                             | no        | 15s           | QUIC keep-alive interval to maintain connection.      |

For `init.strategy`, the "init" is testing the given resolvers for each group. The potentially fatal error, depending on the strategy, is if a group has no functional resolvers.

Blocky pads every query that it sends to an upstream over DoT, DoH or DoQ to a multiple of 128 octets (the EDNS Padding
option, [RFC 8467 §4.1](https://www.rfc-editor.org/rfc/rfc8467#section-4.1)), also the queries that it makes itself,
such as those for the address of an upstream and those of DNSSEC validation. Over DoT a padded query stays within the
payload size that it advertises ([RFC 7830 §4](https://www.rfc-editor.org/rfc/rfc7830#section-4)); over DoH and DoQ
that size is ignored ([RFC 8484 §6](https://www.rfc-editor.org/rfc/rfc8484#section-6),
[RFC 9250 §4.6](https://www.rfc-editor.org/rfc/rfc9250#section-4.6)). Queries over plain DNS are not padded
([RFC 7830 §6](https://www.rfc-editor.org/rfc/rfc7830#section-6)).

### Upstream Groups

To resolve a DNS query, blocky needs external public or private DNS resolvers. Blocky supports DNS resolvers with
following network protocols (net part of the resolver URL):

- tcp+udp (UDP and TCP, dependent on query type)
- https (aka DoH)
- tcp-tls (aka DoT)
- quic (aka DoQ, DNS-over-QUIC per RFC 9250)

!!! hint

    You can (and should!) configure multiple DNS resolvers.
    Per default blocky uses the `parallel_best` upstream strategy where blocky picks 2 random resolvers from the list for each query and
    returns the answer from the fastest one.

Each resolver must be defined as a string in following format: `[net:]host[:port][/path][#commonName]`.

| Parameter  | Type                             | Mandatory | Default value                                     |
| ---------- | -------------------------------- | --------- | ------------------------------------------------- |
| net        | enum (tcp+udp, tcp-tls, https or quic) | no        | tcp+udp                                                          |
| host       | IP or hostname                         | yes       |                                                                  |
| port       | int (1 - 65535)                        | no        | 53 for udp/tcp, 853 for tcp-tls and quic, 443 for https         |
| path       | string                                 | no        | only relevant for https (DoH); ignored for other protocols       |
| commonName | string                           | no        | the host value                                    |

The `commonName` parameter overrides the expected certificate common name value used for verification.

The `path` parameter is only used by the `https` (DoH) protocol, where it is the URL path of the
DNS endpoint (for example `/dns-query`). It is accepted but ignored for all other protocols.

#### DNS Stamp Format

As an alternative to the traditional format, Blocky supports **DNS Stamps** (`sdns://...`), which encode all connection parameters in a compact, shareable format.

DNS Stamps are standardized URIs (following IETF draft-denis-dns-stamps) that include protocol, address, hostname, path, and optional certificate hashes in a single string.

**Format:** `sdns://base64url(payload)`

**Supported Protocols:**

- Plain DNS (`sdns://AA...`)
- DNS-over-HTTPS (`sdns://Ag...`)
- DNS-over-TLS (`sdns://Aw...`)
- DNS-over-QUIC (`sdns://BA...`)

**Benefits:**

- **Compact**: Single string encodes all parameters
- **Portable**: Easy to share and copy
- **Secure**: Includes certificate hashes for automatic certificate pinning
- **Standardized**: Following IETF specification

**Examples:**

```yaml
upstreams:
  groups:
    default:
      # Traditional format
      - 8.8.8.8
      - https://dns.google/dns-query
      - tcp-tls:1.1.1.1:853
      # DNS-over-QUIC (also accepts quic://dns.adguard.com for AdGuard compatibility)
      - quic:dns.adguard.com

      # DNS Stamp format (equivalent servers)
      - sdns://AAcAAAAAAAAABzguOC44Ljg  # Google DNS
      - sdns://AgcAAAAAAAAADTE4NS45NS4yMTguNDKg9_WvKIAeh31986K-KP4UnzJ0p-0p8Tb9UDzjmMuoCw2g9XV9eG8XP2q1MZfsnCKQisBtKuTqoqW29Y678AOXod-gs14FlQz72CWfk3W6EBhwuMPEwOxaUpdX5jFn6d4mqeig7PBiC_ww1ETe9Xetxlw3UFpzui0v2eb_QcPtOtDWWg-gouMnQ2N22OdkBavp_siMtB3i1NA1DU6CkqUxGMS431ugkHjSGlbA4IkdkGIhtpkjMb3RcXLrDzPdoH1cZcbhTDmg1q1wTTQXThIIyVKqq5g16xwGaw3No7Ta1A9FE-jhglqgsl8vNpZ_c5TwmTeIWzM_qjVtcZ_qzzjM6fA1UADz4XSg5kS6aWPjNf52XLmXaxKxDrVClLQkd3ZMyzo6zKOssvygKq4_t78F5MgcQZTcpEUR1PmvMEeG7BrnIYQJz2Kgg1Wg1h2W6_s_oZCW4sAC42A79_2q77InBNqGaAYrvobtS5MgnUgyu0yNdyB7Jd4XWSaC78PKRfV53GZKDtXySPXJM5gcZG5zLmRpZ2l0YWxlLWdlc2VsbHNjaGFmdC5jaAovZG5zLXF1ZXJ5  # Digitale Gesellschaft DoH
```

**Certificate Pinning:**

DNS stamps can include SHA256 certificate hashes for enhanced security. When present, Blocky automatically validates the server's certificate against these hashes, preventing MITM attacks even if a Certificate Authority is compromised.

This is transparent to the user - if a DNS stamp includes certificate hashes, pinning is automatically enabled.

**Creating DNS Stamps:**

Use the [DNS Stamp Calculator](https://dnscrypt.info/stamps/) to create stamps for your DNS servers.

!!! note
    - DNSCrypt protocol is not yet supported
    - Traditional and DNS stamp formats can be mixed in the same configuration
    - DNS stamps with certificate hashes provide additional security through automatic certificate pinning

!!! note
    Blocky needs at least the configuration of the **default** group with at least one upstream DNS server. This group will be used as a fallback, if no client
    specific resolver configuration is available.

    See [List of public DNS servers](additional_information.md#list-of-public-dns-servers) if you need some ideas, which public free DNS server you could use.

You can specify multiple upstream groups (additional to the `default` group) to use different upstream servers for different clients, based on client name (see [Client name lookup](#client-name-lookup)), client IP address or client subnet (as CIDR).

!!! tip

    You can use `*` as wildcard for the sequence of any character or `[0-9]` as number range

!!! example

    ```yaml
    upstreams:
      groups:
        default:
          - 5.9.164.112
          - 1.1.1.1
          - tcp-tls:fdns1.dismail.de:853
          - https://dns.digitale-gesellschaft.ch/dns-query
        laptop*:
          - 123.123.123.123
        10.43.8.67/28:
          - 1.1.1.1
          - 9.9.9.9
    ```

The above example results in:

- `123.123.123.123` as the only upstream DNS resolver for clients with a name starting with "laptop"
- `1.1.1.1` and `9.9.9.9` for all clients in the subnet `10.43.8.67/28`
- 4 resolvers (default) for all others clients.

The logic determining what group a client belongs to follows a strict order: IP, client name, CIDR

If a client matches multiple client name or CIDR groups, a warning is logged and the first found group is used.

The [cache](#caching) gives a client only what the upstreams of its own group answered. Groups with the same upstreams,
in the same order, share what is kept for them.

### Upstream connection timeout

Blocky will wait 2 seconds (default value) for the response from the external upstream DNS server. You can change this
value by setting the `timeout` configuration parameter (in **duration format**).

!!! example

    ```yaml
    upstreams:
      timeout: 5s
      groups:
        default:
          - 46.182.19.48
          - 80.241.218.68
    ```

### Upstream strategy

Blocky supports different upstream strategies (default `parallel_best`) that determine how and to which upstream DNS servers requests are forwarded.

Currently available strategies:

- `parallel_best`: blocky picks 2 random (weighted) resolvers from the upstream group for each query and returns the answer from the fastest one.
  If an upstream failed to answer within the last hour, it is less likely to be chosen for the race.
  This improves your network speed and increases your privacy - your DNS traffic will be distributed over multiple providers.
  (When using 10 upstream servers, each upstream will get on average 20% of the DNS requests)
- `random`: blocky picks one random (weighted) resolver from the upstream group for each query and if successful, returns its response.
  If the selected resolver fails to respond, a second one is picked to which the query is sent.
  The weighting is identical to the `parallel_best` strategy.
  Although the `random` strategy might be slower than the `parallel_best` strategy, it offers more privacy since each request is sent to a single upstream.
- `strict`: blocky forwards the request in a strict order. If the first upstream does not respond, the second is asked, and so on.

An upstream that answers with a failure has failed for the query, like one that does not respond, whatever protocol
it is asked over: `parallel_best` waits for the other upstream of the race, `random` and `strict` ask the next one,
and the weighting of `parallel_best` and `random` makes the upstream less likely to be chosen for the next hour. A
failure is a reply with SERVFAIL, REFUSED or any other RCODE than NOERROR, NXDOMAIN and YXDOMAIN. If none of the
upstreams that were asked has an answer, the client gets such a reply, with its RCODE and its extended DNS errors:
that of the upstream that comes first in the configuration of the group, of those that sent one, whichever of them
answered first. An RCODE above 15, such as BADVERS or BADCOOKIE, is about the exchange between Blocky and the
upstream ([RFC 6891 §6.1.1](https://www.rfc-editor.org/rfc/rfc6891#section-6.1.1)): the client gets SERVFAIL for
it. An upstream that answers the test query at startup with SERVFAIL or with such an RCODE counts as not functional
(see `upstreams.init.strategy`), whatever protocol it is asked over. With another failure it does not: the test
asks for `example.com`, a name that the upstream may not be there for, and a reply such as REFUSED says that about
the query and not about the server.

Blocky reads the reply of an upstream and writes it anew for the client. A reply that it cannot write, such as one
with an HTTPS or SVCB record whose `alpn` holds an empty identifier, is answered with SERVFAIL and is not cached.

!!! warning

    An upstream that blocks a name by answering REFUSED (another Blocky with `blockType: refused`, AdGuard Home in its
    `refused` mode) is not final next to an upstream that answers: `strict` asks the next upstream for the blocked
    name, `parallel_best` and `random` take another upstream's answer, and the upstream that blocks is chosen far less
    often for an hour after each block. A REFUSED says that this server does not answer the query
    ([RFC 9520 §2](https://www.rfc-editor.org/rfc/rfc9520#section-2)), not that the name must not resolve.

    With another upstream in its group, a filter that blocks with an answer (NXDOMAIN or the zero address) is final
    only with `strict`, only as the first upstream of the group, and only while it responds: `parallel_best` returns
    the answer of whichever of the upstreams it picks is faster, and `random` asks the filter for only some of the
    queries. For a filter that is final with every strategy, make it the only upstream of its group, or block in this
    Blocky.

!!! example

    ```yaml
    upstreams:
      strategy: strict
      groups:
        default:
          - 1.2.3.4
          - 9.8.7.6
    ```

## Bootstrap DNS configuration

These DNS servers are used to resolve upstream DoH and DoT servers that are specified as host names, and list domains.
It is useful if no system DNS resolver is configured, and/or to encrypt the bootstrap queries.

| Parameter  | Type                 | Mandatory                   | Default value | Description                                                                  |
| ---------- | -------------------- | --------------------------- | ------------- | ---------------------------------------------------------------------------- |
| upstream   | Upstream (see above) | no                          |               |                                                                              |
| ips        | List of IPs          | yes, if upstream is DoT/DoH |               | Only valid if upstream is DoH or DoT                                         |
| resolvFile | string (file path)   | no                          |               | Read nameservers from a `resolv.conf`(5) file and use them as bootstrap DNS. Cannot be combined with `upstream`/`ips` in the same entry |

When using an upstream specified by IP, and not by hostname, you can write only the upstream and skip `ips`.

If `bootstrapDns` is not set, blocky uses the operating system's resolver (`/etc/resolv.conf` on Linux). On systems where the
DHCP-provided resolvers live elsewhere (for example OpenWrt writes them to `/tmp/resolv.conf.auto`), use a `resolvFile` entry to
point blocky at the right file. The file is parsed once at startup; its `nameserver` entries are used as plain-DNS bootstrap servers.

!!! note

    Works only on Linux/\*nix OS due to golang limitations under Windows.

!!! example

    ```yaml
        bootstrapDns:
          - upstream: tcp-tls:dns.example.com
            ips:
            - 123.123.123.123
          - upstream: https://234.234.234.234/dns-query
          # read the DHCP-provided resolvers from a file (e.g. OpenWrt)
          - resolvFile: /tmp/resolv.conf.auto
    ```

## Filtering

Under certain circumstances, it may be useful to filter some types of DNS queries. You can define one or more DNS query
types, all queries with these types will be dropped (empty answer will be returned).

!!! example

    ```yaml
    filtering:
      queryTypes:
        - AAAA
    ```

This configuration will drop all 'AAAA' (IPv6) queries.

When `AAAA` is filtered, Blocky additionally strips the `ipv6hint` SvcParam from `HTTPS` and `SVCB`
(RFC 9460) answers. Without this, clients could still discover and connect to IPv6 endpoints
advertised in those records, bypassing the `AAAA` filter. Other SvcParams (e.g. `alpn`, `ipv4hint`)
are left untouched. Because stripping a hint changes the record, any DNSSEC signature on the
affected `HTTPS`/`SVCB` record is removed and the `AD` (authenticated data) flag is cleared for
that response.

## DNS rebinding protection

In a DNS rebinding attack, an attacker-controlled domain first resolves to a public IP, then
re-resolves to a private address, letting a victim's browser reach devices on the local network
under the attacker's origin. When this protection is enabled, blocky drops any answer from the
general upstream resolvers that contains a non-public IP address — in `A`/`AAAA` records or in
`ipv4hint`/`ipv6hint` SvcParams of `HTTPS`/`SVCB` records, in any section of the response
(answer, authority or additional) — and returns an empty `NOERROR` response instead (visible as
response type `REBIND` with reason `REBIND (rebinding protection)` in query logs and metrics;
the offending IP is logged at debug level). Rebinding hits count as **blocked** in the
[statistics](#statistics), and are reported to clients as Extended DNS Error `15 (Blocked)`.
**Disabled by default.**

!!! note "Upgrading"

    Rebinding hits previously used the `FILTERED` response type. Query log rows written before
    the upgrade keep the old value, so a dashboard grouping by response type shows `FILTERED` and
    `REBIND` side by side for the retention period. The same applies to Prometheus counters,
    which are labelled per response type.

The following ranges are considered non-public:

| Range                                           | Description             |
| ----------------------------------------------- | ----------------------- |
| `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16` | IPv4 private (RFC 1918) |
| `fc00::/7`                                      | IPv6 unique local       |
| `127.0.0.0/8`, `::1`                            | loopback                |
| `169.254.0.0/16`, `fe80::/10`                   | link-local              |
| `0.0.0.0`, `::`                                 | unspecified             |

Answers from [conditional upstreams](#conditional-dns-resolution), custom DNS and the hosts file
are never inspected, so internal zones served by trusted internal resolvers keep working without
any extra configuration. One exception: a `customDNS` entry of type `CNAME` resolves its target
through the regular chain (see [CNAME resolution](#cname-resolution)), so if the target resolves
to a private IP via the general upstreams (e.g. a DDNS name pointing into the LAN), that lookup
is inspected and the entry silently loses its address records — add the CNAME **target** name to
the allowlist to keep it working. Note that all `upstreams.groups` — **including client-specific
groups** — count as general upstream resolvers and are inspected; to serve an internal zone from
an internal resolver, use a conditional mapping instead of a client-keyed group. Lookups blocky
performs for its own operation (e.g. resolving `blocking.clientGroupsBlock` FQDN client
identifiers) are exempt from the protection.

For split-horizon domains that legitimately resolve to private IPs via the public upstreams, add
them to the allowlist. Entries match the domain itself and all of its subdomains; matching is
done on the name of the inspected query, so a `CNAME` inside an upstream answer pointing at an
allowlisted name does not bypass the protection (for `customDNS` `CNAME` entries the inspected
query is the lookup of the CNAME target, so allowlist the **target** name, not the entry's
name). Rewrite rules do not affect matching: a `customDNS.rewrite` or `conditional.rewrite`
target is used only for that resolver's own lookup and is never handed down the chain, so
allowlist the name the client asks for. Entries must be plain domain names: wildcards
(`*.example.com`), regexes and whitespace are rejected at startup, and internationalized domains
must be given in punycode (`xn--…`) form.

!!! example

    ```yaml
    rebindingProtection:
      enable: true
      allowedDomains:
        - intranet.example.com
    ```

!!! note

    The protection runs above the cache: the upstream answer is cached unchanged for its
    regular TTL, and every cache hit is re-inspected, so repeat queries for a blocked domain
    keep showing `REBIND`. This also covers cache entries synchronized from other instances
    through [redis](#redis). Answers from trusted local sources (conditional upstreams,
    special-use domains) are never written to the cache, so they cannot resurface as cached
    upstream answers and become subject to inspection.

    The protection does not cover NAT64/DNS64 setups: an IPv6 answer embedding a private IPv4
    address under a NAT64 prefix (e.g. `64:ff9b::192.168.1.1`) is not detected, and answers
    synthesized by blocky's own [DNS64](#dns64) resolver are not inspected at all (the internal
    `A` lookup they are derived from enters the resolver chain below the protection). On
    networks with a NAT64 gateway, DNS rebinding via synthesized IPv6 answers is therefore not
    prevented.

## Rate limiting per client IP

Blocky can enforce a per-client query rate limit at the head of the resolver chain. **Disabled by default.** This is _not_ a DDoS defense — for that, run [fail2ban](https://www.fail2ban.org/) or [crowdsec](https://www.crowdsec.net/) at the firewall, which can drop traffic before it reaches Blocky. The limiter is intended for misbehaving clients, runaway scripts, and the kind of low-volume amplification that can enroll a public Blocky instance in someone else's DNS reflection attack ([issue #1135](https://github.com/0xERR0R/blocky/issues/1135)).

When a client exceeds its bucket, the query is **dropped silently** (no UDP response, no DNS error) so that amplification ratio against a spoofed-source attacker is zero. A WARN log line is emitted (throttled to ≤ 1 line per bucket per second) so fail2ban can match against it.

An HTTP request cannot be left without a response. Over DoH and for `/api/query`, a dropped query gets the status `429 Too Many Requests` ([RFC 6585 §4](https://www.rfc-editor.org/rfc/rfc6585#section-4)) and no DNS message; it is logged and counted like every dropped query.

### Configuration

```yaml
rateLimit:
  enable: true
  rate: 50           # avg queries per second per client
  burst: 100         # optional, default rate × 2; must be >= rate
  ipv4Prefix: 32     # default: aggregate by /32 (one IP = one client)
  ipv6Prefix: 64     # default: aggregate by /64 (one subscriber prefix)
  allowlist:
    - 127.0.0.1/32   # localhost (recommended if /api/query is used)
    - ::1/128
    - 10.0.0.0/8
    - 192.168.0.0/16
```

The limiter is a **token bucket** per client. Tokens refill at `rate` per second, capped at `burst`. Each query that reaches the resolver chain consumes one token (a message refused before it takes none: see [Queries that Blocky refuses](#queries-that-blocky-refuses)). When the bucket is empty, the query is dropped.

- `rate` is the long-run sustained limit in queries/second.
- `burst` is the bucket capacity — how many queries an idle client may spend at once before being throttled to `rate`. Optional; defaults to `rate × 2` if omitted or set to 0.
- `ipv6Prefix` defaults to `/64` because residential IPv6 typically allocates a `/64` per subscriber; aggregating by `/64` keeps an attacker from cheaply rotating source addresses within their own subnet.

With the limiter enabled, a query for the [health check name](#healthcheck) is answered above it for a probe alone: a query to a DNS listener from a loopback address, which is this host's, or from an address in `allowlist`. It takes no token and is never dropped, unless Blocky refuses it (see [Queries that Blocky refuses](#queries-that-blocky-refuses)). A full bucket store, which a flood from source addresses that are not real can cause, must not make a Blocky that serves fail its own liveness probe and be restarted. Every other query for the name, and so every one over HTTP (DoH and `/api/query`), is a query like any other: the limiter treats it like any query of its address, and it waits for the [client name lookup](#client-name-lookup) where one is configured. With the limiter, a probe therefore asks a DNS listener, and one on another host belongs in `allowlist`. Without the limiter the name is answered first for every address, on every listener.

**Example — `rate: 100, burst: 200`:**

| Time | Bucket | Client sends | Result |
|------|--------|--------------|--------|
| 0.00 s | 200 (full) | 200 queries instantly | all 200 allowed, bucket drained |
| 0.00 s | 0 | 1 more query | **dropped** |
| 0.50 s | 50 (refilled at 100/s) | 50 queries | all 50 allowed |
| 0.50 s | 0 | 1 more query | **dropped** |
| 2.50 s | 200 (capped) | 200 queries instantly | all 200 allowed (burst recovered after 2 s idle) |

Pick `burst == rate` for a strict steady-state limiter with no spike tolerance. Pick `burst` 2–10× `rate` to let typical browser page loads through (a single page can trigger 30–80 DNS lookups in well under a second) while still capping long-running abusers at `rate` qps.

### Sample fail2ban filter

`/etc/fail2ban/filter.d/blocky-ratelimit.conf`:

```ini
[Definition]
failregex = ^.*rate-limiting: dropped query.*client_ip=<HOST>.*$
ignoreregex =
```

This filter assumes `logFormat: text` (the default); with `logFormat: json` the field becomes `"client_ip":"<HOST>"` and the regex must be adjusted accordingly.

### Metrics

- `blocky_rate_limit_drops_total{protocol="UDP|TCP|TLS|HTTP|HTTPS|HTTP3|API"}` — counter, incremented on every drop (label cardinality is bounded).
- `blocky_rate_limit_cap_exhausted_total` — counter, incremented when a new client is dropped because the in-memory bucket store has reached its hard cap. A non-zero value means the store is under sustained pressure from many distinct clients.
- `blocky_rate_limit_active_buckets` — gauge, current number of in-memory token buckets.

Per-client IP is intentionally not a Prometheus label; it lives in the log line. Per-IP analysis is better served by log aggregation (Loki, ELK) than by Prometheus.

## FQDN only

In domain environments, it may be useful to only respond to FQDN requests. If this option is enabled blocky will respond immediately
with NXDOMAIN if the request is not a valid FQDN. The request is therefore not processed further by other options like custom or conditional.
Please be aware that by enabling this your resolution will break unless every query is for a fully qualified domain name.

!!! example

    ```yaml
    fqdnOnly:
      enable: true
    ```

## Custom DNS

You can define your own domain name mappings for local DNS resolution. This is useful for creating user-friendly names for network devices, defining domain names for local services, or creating your own DNS zone.

Custom DNS supports multiple record types (A, AAAA, CNAME, TXT, SRV, HTTPS, SVCB) and provides automatic reverse DNS lookups for defined IP addresses.

| Parameter           | Type                                                   | Mandatory | Default value | Description                                                                                |
| ------------------- | ------------------------------------------------------ | --------- | ------------- | ------------------------------------------------------------------------------------------ |
| customTTL           | duration used for simple mappings (no unit is minutes) | no        | 1h            | Time-to-live for DNS records defined in the mapping section                                |
| rewrite             | string: string (domain: domain)                        | no        |               | Domain rewriting rules applied before DNS resolution                                       |
| mapping             | string: string (hostname: address list)                | no        |               | Simple domain to IP mappings                                                               |
| clientMapping       | client: mapping (client identifier: hostname: address list) | no   |               | Simple domain to IP mappings for particular clients, see [Per-client mapping](#per-client-mapping) |
| zone                | string containing a DNS Zone                           | no        |               | DNS zone file content for more complex configurations                                      |
| filterUnmappedTypes | boolean                                                | no        | true          | Whether to filter query types that aren't defined for a domain or forward them to upstream |

### Simple Mapping

The `mapping` parameter allows you to define simple domain-to-IP mappings. You can specify multiple IP addresses for a single domain by separating them with commas.

!!! example

    ```yaml
    customDNS:
      customTTL: 1h
      mapping:
        printer.lan: 192.168.178.3
        otherdevice.lan: 192.168.178.15,2001:0db8:85a3:08d3:1319:8a2e:0370:7344
    ```

This configuration will resolve:
- `printer.lan` to IPv4 address `192.168.178.3`
- `otherdevice.lan` to both IPv4 address `192.168.178.15` and IPv6 address `2001:0db8:85a3:08d3:1319:8a2e:0370:7344`

### Subdomain Resolution

Custom DNS automatically resolves subdomains of defined domains. For example, with the above configuration, queries for `my.printer.lan` or `any.subdomain.of.printer.lan` will also resolve to `192.168.178.3`.

To define only the subdomains of a domain, at any depth, start the name with `*.`. The name must be in quotes, as `*` has
a special meaning in YAML:

!!! example

    ```yaml
    customDNS:
      mapping:
        "*.example.com": 192.168.178.3
        nas.example.com: 192.168.178.4
    ```

This configuration will resolve:
- `www.example.com` and `a.b.example.com` to `192.168.178.3`
- `nas.example.com` and its subdomains to `192.168.178.4`, as the most specific name wins
- `example.com` through the upstream resolvers

If both `example.com` and `*.example.com` are defined, the first one is used for `example.com` and the second one for its
subdomains. `*` is a wildcard only as the whole first label, so `www*.example.com` or `www.*.example.com` do not match
other names. Wildcards also work in [`clientMapping`](#per-client-mapping) and in the [`zone`](#zone-file).

### Per-client mapping

With `clientMapping`, a name can resolve differently depending on which client asks (split-horizon DNS). Each entry
is keyed by the clients it applies to and holds a mapping in the same format as `mapping`:

!!! example

    ```yaml
    customDNS:
      mapping:
        printer.lan: 192.168.178.3
      clientMapping:
        # clients on the LAN get the internal address
        192.168.68.0/22:
          www.domain.io: 192.168.1.75
        # clients on the overlay network get another one
        192.168.128.0/22:
          www.domain.io: 100.64.0.5
        # this one device on the LAN gets the public answer, from upstream
        192.168.68.10: {}
    ```

    Every client resolves `printer.lan` to `192.168.178.3`. `www.domain.io` resolves to `192.168.1.75` for LAN clients,
    to `100.64.0.5` for overlay clients, and through the upstream resolvers for everyone else, `192.168.68.10` included.

A client is identified like in [blocking client groups](#client-groups): by client name (see
[Client name lookup](#client-name-lookup)), with `*`, `?` and `[...]` wildcards allowed, by IP address or by subnet in
CIDR notation. Several identifiers can share one entry, separated by commas (`laptop,phone*,192.168.178.20`).
A fully qualified domain name is compared to the client names only; unlike in client groups, it is not resolved to
addresses. Each client may appear in only one entry.

**Exactly one entry applies to a client**, the most specific one that matches it:

1. a client name (a name without wildcards before one with wildcards, see 3.)
2. the client's IP address
3. a client name with wildcards
4. the subnet with the longest prefix

Entries that are not chosen do not apply at all, so an entry for one address can carve a device out of its subnet's
entry, even with an empty mapping as above.

The usual [subdomain resolution](#subdomain-resolution) tries the queried name first and then each parent. For a
client with an entry, every one of those names is looked up in the client's entry first and then in `mapping` and
`zone`; the most specific name found anywhere answers. So the most specific name wins, and on the same name the
client's entry wins. For the subdomains of `home.lan`, `*.home.lan` is more specific than `home.lan`, so a `*.home.lan` in
`mapping` wins over a `home.lan` in the client's entry:

!!! example

    ```yaml
    customDNS:
      mapping:
        ha.home.lan: 192.168.178.10
        corp.lan: 192.168.178.30
        printer.lan: 192.168.178.3
      clientMapping:
        192.168.68.0/22:
          home.lan: 192.168.68.22
          vpn.corp.lan: 192.168.68.30
          printer.lan: 192.168.68.3
    ```

    For a client in `192.168.68.0/22`: `ha.home.lan` resolves to `192.168.178.10` (the more specific global name),
    `nas.home.lan` to `192.168.68.22`, `vpn.corp.lan` to `192.168.68.30`, `mail.corp.lan` to `192.168.178.30`
    and `printer.lan` to `192.168.68.3`.

A name in the client's entry replaces the records of the same name in `mapping` and `zone` entirely, whatever their
types. With `filterUnmappedTypes: true`, a query for a type the client's entry does not define for that name (an
`AAAA` query for a name mapped to an IPv4 address only, say) gets an empty answer, even if `mapping` defines that
type for the same name; with `false`, it is forwarded upstream.

`customTTL`, `rewrite` and [CNAME resolution](#cname-resolution) apply to client entries as they do to `mapping`;
a CNAME's target is resolved as the same client sees it. The `zone` applies to every client.
[Reverse lookups](#reverse-dns) answer with the names the asking client resolves locally: the addresses of its entry,
and those of `mapping` and `zone` except for names its entry also holds. Resolving client names from custom DNS
([Client name lookup](#client-name-lookup)) uses `mapping` and `zone` only.

Answers from custom DNS, per-client ones included, never pass through the [cache](#caching), so one client's answer is
never served to another.

### Domain Rewriting

With the optional `rewrite` parameter, you can replace part of a domain query with another string before resolution is performed:

!!! example

    ```yaml
    customDNS:
      rewrite:
        home: lan
        example.com: example-rewrite.com
        edge.example.com: edge.example.com
      mapping:
        printer.lan: 192.168.178.3
        example-rewrite.com: 1.2.3.4
    ```

With this configuration:
- A query for `printer.home` will be rewritten to `printer.lan` and return `192.168.178.3`
- A query for `sub.example.com` will be rewritten to `sub.example-rewrite.com` and return `1.2.3.4`
- `edge.example.com` and `vpn.edge.example.com` will keep their original names.

For both `customDNS.rewrite` and `conditional.rewrite`, the most specific matching suffix wins, regardless of rule order.
A rule normally rewrites only subdomains, so `example.com` itself stays unchanged. To exempt a domain and its subdomains
from a broader rule, map it to itself as shown above. A more specific rule can still override that exception.
Rewrite keys and targets are case-insensitive and may end with a dot. Blocky rejects conflicting targets for the same
key, including different spellings such as `Example.com.` and `example.com`.

### Zone File

For more complex configurations, you can use the `zone` parameter to define a DNS zone file:

!!! example

    ```yaml
    customDNS:
      zone: |
        $ORIGIN example.com.
        www 3600 A 1.2.3.4
        www 3600 AAAA 2001:db8:85a3::8a2e:370:7334
        @ 3600 CNAME www
    ```

The zone file supports standard DNS zone file syntax including:
- `$ORIGIN` - sets the origin for relative domain names
- `$TTL` - sets the default TTL for records in the zone
- `$INCLUDE` - includes another zone file relative to the blocky executable
- `$GENERATE` - generates a range of records

For records defined using the `zone` parameter, the `customTTL` parameter is unused. Instead, the TTL is defined in the zone directly.

custom DNS answers queries for `A`, `AAAA`, `CNAME`, `TXT`, `SRV`, `HTTPS` and `SVCB` records. Other
record types that are valid in a zone file (for example `SOA`, `NS`, `MX`, `CAA` or the DNSSEC
records of a signed zone) may be present in the zone, but they are not answered by custom DNS: a
query for such a type gets the same response as a query for a type that is not defined for the name
(an empty answer, or the query is forwarded upstream when `filterUnmappedTypes` is `false`).

`HTTPS` and `SVCB` records ([RFC 9460](https://www.rfc-editor.org/rfc/rfc9460)) are returned as written
in the zone, with all their SvcParams. Browsers send an `HTTPS` query next to `A`/`AAAA` for every
name, so this lets local services announce HTTP/3 support, an alternate port or address hints:

!!! example

    ```yaml
    customDNS:
      zone: |
        $ORIGIN example.com.
        app 3600 A     192.168.1.10
        app 3600 HTTPS 1 . alpn="h3,h2" ipv4hint=192.168.1.10
    ```

When `AAAA` queries are [filtered](#filtering), the `ipv6hint` SvcParam is removed from these answers
too.

### CNAME Resolution

When a CNAME record is defined and a query matches that record, blocky will:
1. Return the CNAME record in the answer
2. Additionally resolve the target of the CNAME and include those records in the answer
3. Protect against CNAME loops (where CNAMEs point to each other in a loop)

The target resolution in step 2 goes through the regular resolver chain. If
[rebinding protection](#dns-rebinding-protection) is enabled and the target resolves to a
private IP via the general upstreams, add the target name to its allowlist.

The query for the target is the client's query with the name of the target: its flags (RD, CD, AD), the DO bit and
its EDNS options, such as an [ECS option](#edns-client-subnet-options), go to the upstream as they do for a name
without a CNAME.

The query for the CNAME is answered with what the resolution of the target ends with, as a client gets it that
follows the CNAME itself ([RFC 6604 §3](https://www.rfc-editor.org/rfc/rfc6604#section-3)):

- An answer for the target comes with the CNAME record in front of its records, with its authority and additional
  sections and with the EDNS options of the reply, as for a name without a CNAME. The AD flag is not set: the CNAME
  record is not signed.
- If the target does not exist, the answer is NXDOMAIN, with the CNAME record and the authority section of the
  reply for the target ([RFC 2308 §2.1](https://www.rfc-editor.org/rfc/rfc2308#section-2.1)).
- If the resolution of the target fails, with SERVFAIL, REFUSED or another RCODE that is no answer, the query is
  answered with that RCODE and the extended DNS errors of the reply, without the CNAME record. A target that Blocky
  blocks with `blockType: refused` ends the query in that block, with its reason. With a `rewrite` and
  `fallbackUpstream`, the original query is sent to the upstream resolver instead.

### Reverse DNS

Blocky automatically creates reverse DNS (PTR) records for all defined A and AAAA records. This allows reverse lookups from IP addresses to domain names. The records of a [wildcard](#subdomain-resolution) have no reverse DNS records.

### Filtering Unmapped Types

With `filterUnmappedTypes = true` (default), blocky will filter all queries with unmapped types. For example, if you only define an A record for `printer.lan`, an AAAA query for the same domain will return an empty result.

With `filterUnmappedTypes = false`, unmapped type queries will be forwarded to the upstream DNS server. For example, an AAAA query for `printer.lan` (when only an A record is defined) will be sent to the upstream resolver.

## Conditional DNS resolution

You can define, which DNS resolver(s) should be used for queries for the particular domain (with all subdomains). This
is for example useful, if you want to reach devices in your local network by the name. Since only your router know which
hostname belongs to which IP address, all DNS queries for the local network should be redirected to the router.

The optional parameter `rewrite` behaves the same as with custom DNS.

The optional parameter `fallbackUpstream`, if false (default), return empty result if after rewrite, the mapped resolver returned an empty answer. If true, the original query will be sent to the upstream resolver.
It only has an effect together with `rewrite`; without any rewrite rules it is ignored.

**Usage:** One usecase when having split DNS for internal and external (internet facing) users, but not all subdomains are listed in the internal domain

!!! example

    ```yaml
    conditional:
      fallbackUpstream: false
      rewrite:
        example.com: fritz.box
        replace-me.com: with-this.com
      mapping:
        fritz.box: 192.168.178.1
        lan.net: 192.170.1.2,192.170.1.3
        # for reverse DNS lookups of local devices
        178.168.192.in-addr.arpa: 192.168.178.1
        # for all queries under a TLD (e.g. *.xyz)
        xyz: 1.1.1.1
        # for all unqualified hostnames
        .: 168.168.0.1
    ```

!!! tip

    You can use `.` as wildcard for all non full qualified domains (domains without dot)

A mapping key matches the domain itself and all of its subdomains. Since a bare TLD is just a
parent domain, you can use it to forward an entire TLD to a specific resolver. For example,
`xyz: 1.1.1.1` sends every query ending in `.xyz` (such as `foo.xyz` and `a.b.xyz`) to `1.1.1.1`,
just like dnsmasq's `server=/xyz/1.1.1.1`.

In this example, a DNS query "client.fritz.box" will be redirected to the router's DNS server at 192.168.178.1 and client.lan.net to 192.170.1.2 and 192.170.1.3.
The query "client.example.com" will be rewritten to "client.fritz.box" and also redirected to the resolver at 192.168.178.1.

If not found and if `fallbackUpstream` was set to `true`, the original query "blog.example.com" will be sent upstream.

All unqualified host names (e.g. "test") will be redirected to the DNS server at 168.168.0.1.

One usecase for `fallbackUpstream` is when having split DNS for internal and external (internet facing) users, but not all subdomains are listed in the internal domain.

### Per-client conditional mapping

With `clientMapping`, a domain is redirected only for particular clients, or to another resolver for them. Each entry is
keyed by the clients it applies to and holds a mapping in the same format as `mapping`:

!!! example

    ```yaml
    conditional:
      mapping:
        # every client, guests included
        printer.home.example: 10.0.0.5
      clientMapping:
        # every other client can resolve the whole internal domain
        0.0.0.0/0,::/0:
          home.example: 10.0.0.5
        # the guest network can't
        192.168.0.0/24: {}
    ```

    A client in `192.168.0.0/24` gets `printer.home.example` from 10.0.0.5. Its query for `nas.home.example` goes to the
    [upstream resolvers](#upstream-groups) like any other. All other clients get both names from 10.0.0.5.

Clients are identified as in [`customDNS.clientMapping`](#per-client-mapping), and exactly one entry applies to a
client: the most specific one that matches it. `mapping` applies to every client in addition to its entry. The most
specific domain found in either of them wins, and on the same domain the client's entry wins.

`rewrite` and `fallbackUpstream` apply to every client. What a client's entry redirects bypasses the [cache](#caching),
so clients with different entries never get each other's answers.

## Client name lookup

Blocky can try to resolve a user-friendly client name from the IP address or server URL (DoT and DoH). This is useful
for defining of blocking groups, since IP address can change dynamically.

### Resolving client name from URL/Host

If DoT or DoH is enabled, you can use a subdomain prefixed with `id-` to provide a client name (wildcard ssl certificate
recommended).

Example: domain `example.com`

DoT Host: `id-bob.example.com` -> request's client name is `bob`
DoH URL: `https://id-bob.example.com/dns-query` -> request's client name is `bob`

For DoH you can also pass the client name as url parameter:

DoH URL: `https://blocky.example.com/dns-query/alice` -> request's client name is `alice`

### Resolving client name from IP address

Blocky resolves a client's name from its IP address using the first of the following sources that yields a match:

1. **Custom client name mapping** – names defined manually via `clientLookup.clients` (see below).
2. **Local in-memory sources** – reverse (IP → name) entries already known to Blocky from your
   [custom DNS](#custom-dns) records and [hosts files](#hosts-file). This works automatically, requires no
   `clientLookup.upstream`, and performs no network lookup. For example, a hosts file entry `192.168.1.11 unifi`
   makes the client name of `192.168.1.11` resolve to `unifi`.
3. **rDNS upstream** – a reverse DNS lookup against the DNS server configured in `clientLookup.upstream`
   (typically your router).

If none of these returns a name, the IP address is used as the client name.

!!! note

    Because client names are also used for [blocking groups](#blocking-and-allowlisting) and
    [client-specific upstream groups](#upstreams-configuration), enabling local sources (custom DNS / hosts files) can change which
    group a client matches if a group is keyed on a name now resolved from those sources.

#### Single name order

Some routers return multiple names for the client (host name and user defined name). With
parameter `clientLookup.singleNameOrder` you can specify, which of retrieved names should be used.

#### Custom client name mapping

You can also map a particular client name to one (or more) IP (ipv4/ipv6) addresses. Parameter `clientLookup.clients`
contains a map of client name and multiple IP addresses.

!!! example

    ```yaml
    clientLookup:
      upstream: 192.168.178.1
      singleNameOrder:
        - 2
        - 1
      clients:
        laptop:
          - 192.168.178.29
    ```

    Use `192.168.178.1` for rDNS lookup. Take second name if present, if not take first name. IP address `192.168.178.29` is mapped to `laptop` as client name.

## Blocking and allowlisting

Blocky can use lists of domains and IPs to block (e.g. advertisement, malware,
trackers, adult sites). You can group several list sources together and define the blocking behavior per client.
Blocking uses the [DNS sinkhole](https://en.wikipedia.org/wiki/DNS_sinkhole) approach. For each DNS query, the domain name from
the request, IP address from the response, and any CNAME records will be checked to determine whether to block the query or not.

To avoid over-blocking, you can use allowlists.

You can also activate list groups only during configured time windows by using schedules.

### Definition allow/denylists

Lists are defined in groups. This allows using different sets of lists for different clients.

Each list in a group is a "source" and can be downloaded, read from a file, or inlined in the config. See [Sources](#sources) for details and configuring how those are loaded and reloaded/refreshed.

The supported list formats are:

1. the well-known [Hosts format](<https://en.wikipedia.org/wiki/Hosts_(file)>)
2. one domain per line (plain domain list)
3. one wildcard per line
4. one regex per line

!!! example

    ```yaml
    blocking:
      denylists:
        ads:
          - https://s3.amazonaws.com/lists.disconnect.me/simple_ad.txt
          - https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts
          - |
            # inline definition using YAML literal block scalar style
            # content is in plain domain list format
            someadsdomain.com
            anotheradsdomain.com
            *.wildcard.example.com # blocks wildcard.example.com and all subdomains
          - |
            # inline definition with a regex
            /^banners?[_.-]/
        special:
          - https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/fakenews/hosts
      allowlists:
        ads:
          - allowlist.txt
          - /path/to/file.txt
          - |
            # inline definition with YAML literal block scalar style
            allowlistdomain.com
    ```

    In this example you can see 2 groups: **ads** and **special** with one list. The **ads** group includes 2 inline lists.

!!! warning

    Allowlists take precedence over denylists: if a domain is both blocked and allowed, it will be allowed.
    This holds across **all** groups assigned to a client, so an allowlist in one group also excepts a domain that another of the client's groups denies. That is how you add client-specific exceptions to a shared denylist without duplicating it.

    If **every** group assigned to a client has only allowlist entries, that client switches to exclusive allow mode: only the domains on those allowlists are resolved, everything else is blocked. Giving the client at least one group with denylist entries keeps the normal behavior, where allowlists are exceptions.

!!! warning
    You must also define a client group mapping, otherwise the allow/denylist definitions will have no effect.

#### Wildcard support

You can use wildcards to block a domain and all its subdomains.
Example: `*.example.com` will block `example.com` and `any.subdomains.example.com`.
Wildcards are case-insensitive. A wildcard may also be a top-level domain: `*.com` blocks `com` and every domain below it.
If several wildcards match a domain, the broadest one is reported as the block reason.

#### Regex support

You can use regex to define patterns to block. A regex entry must start and end with the slash character (`/`). Some
Examples:

- `/baddomain/` will block `www.baddomain.com`, `baddomain.com`, but also `mybaddomain-sometext.com`
- `/^baddomain/` will block `baddomain.com`, but not `www.baddomain.com`
- `/^apple\.(de|com)$/` will only block `apple.de` and `apple.com`

!!! warning
    Regexes use more a lot more memory and are much slower than wildcards, you should use them as a last resort.

#### Storage of entries

Exact domains and wildcards are stored as 64-bit hashes, not as text. This keeps even multi-million entry lists small
(roughly 10 bytes per entry) and makes lookups fast. Regex entries are kept as written.

As a consequence:

- The text of a matched rule is not stored. It is derived from the query: for an exact entry it is the lowercased
  domain, for a wildcard it is `*.` followed by the matching suffix of the domain. This is what you see as the block
  reason, in the query log and in the API.
- A different domain can, with a very small probability, hash to the same value as a listed entry and be treated as
  listed. The probability is about N / 2^64 per lookup for N entries (about 5 in 10^14 for one million entries), and
  a few times higher for wildcards, because every parent of the queried domain is checked. On a denylist this
  wrongly blocks a domain, on an allowlist it wrongly allows one. At this probability neither is a practical concern.
- The hashes are seeded with a random value chosen each time a list is loaded, which makes crafting a domain that
  collides with a specific entry, for example one on your allowlist, impractical. The hash is not a vetted keyed hash,
  so this is a practical barrier, not a cryptographic guarantee. The seed is never written to disk.

### Client groups

In this configuration section, you can define, which blocking group(s) should be used for which client in your network.
Example: All clients should use the **ads** group, which blocks advertisement and kids devices should use the **adult**
group, which blocky adult sites.

Clients without an explicit group assignment will use the **default** group.

You can use the client name (see [Client name lookup](#client-name-lookup)), client's IP address, client's full-qualified domain name
or a client subnet as CIDR notation.

If full-qualified domain name is used (for example "myclient.ddns.org"), blocky will try to resolve the IP address (A and AAAA records) of this domain.
If client's IP address matches with the result, the defined group will be used.

!!! example

    ```yaml
    blocking:
      clientGroupsBlock:
      # default will be used, if no special definition for a client name exists
        default:
          - ads
          - special
        laptop*:
          - ads
        192.168.178.1/24:
          - special
        kid-laptop:
          - ads
          - adult
    ```

    All queries from network clients, whose device name starts with `laptop`, will be filtered against the **ads** group's lists. All devices from the subnet `192.168.178.1/24` against the **special** group and `kid-laptop` against **ads** and **adult**. All other clients: **ads** and **special**.

!!! tip

    You can use `*` as wildcard for the sequence of any character or `[0-9]` as number range

### Schedule-based blocking

You can define named schedules and assign them to list groups. A list group is active only when at least one assigned schedule is active.

Rules:

1. If a list group has no schedule mapping, it is always active.
2. If a list group has multiple schedules, they are combined with OR logic (any active schedule enables the list).
3. Schedules use local server time. During daylight-saving transitions, only the specific skipped minutes are unobservable (a window overlapping the gap fires for its non-skipped portion); windows in the repeated hour fire twice.
4. Scheduling an allowlist-only group (a group that has allowlist entries but no denylist entries) time-gates that group's allowlist enforcement: outside the schedule, that allowlist is not consulted. Other active groups for the client (denylists or other allowlist-only groups) are still evaluated normally.
5. Whether a client is in exclusive allow mode (see [Definition allow/denylists](#definition-allowdenylists)) follows from its configured groups, not from which of them are currently active. A schedule that deactivates the client's denylist group therefore never turns the client's remaining allowlists into a whitelist.

Each schedule supports:

- `weekdays`: required, list of `mon`, `tue`, `wed`, `thu`, `fri`, `sat`, `sun`
- `start` and `end`: optional `HH:MM` times

Time behavior:

1. Omit both `start` and `end` for full-day schedule on selected weekdays.
2. Set both `start` and `end` for a bounded window (`start <= now < end`).
3. If `start > end`, the schedule is overnight (for example `22:00` to `06:00`).
4. Do not set only one of `start` or `end`.

!!! example

    ```yaml
    blocking:
      denylists:
        ads:
          - https://example.org/ads.txt
        social:
          - https://example.org/social.txt

      schedules:
        workhours:
          weekdays: [mon, tue, wed, thu, fri]
          start: "08:00"
          end: "18:00"
        nights:
          weekdays: [sun, mon, tue, wed, thu]
          start: "22:00"
          end: "06:00"
        weekend-all-day:
          weekdays: [sat, sun]

      listSchedules:
        social: [workhours, nights]

      clientGroupsBlock:
        default:
          - ads
          - social
    ```

    In this example, `ads` is always active (no schedule mapping), while `social` is active during work hours or night window.

### Block type

You can configure, which response should be sent to the client, if a requested query is blocked. The `zeroIP` and
custom IP modes answer only A and AAAA queries and return NXDOMAIN for other types, while `nxDomain` and `refused`
apply to every query type:

| blockType  | Example                                                 | Description                                                                                                                                                                            |
| ---------- | ------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| zeroIP     | zeroIP                                                  | This is the default block type. Server returns 0.0.0.0 (or :: for IPv6) as result for A and AAAA queries                                                                               |
| nxDomain   | nxDomain                                                | return NXDOMAIN as return code                                                                                                                                                         |
| refused    | refused                                                 | return REFUSED as return code for every query type, with no answer or authority records. **Caveat:** stub resolvers and forwarders commonly treat REFUSED as a server failure and fall back to another configured DNS server, which bypasses blocking. |
| custom IPs | 192.100.100.15, 2001:0db8:85a3:08d3:1319:8a2e:0370:7344 | comma separated list of destination IP addresses. Should contain ipv4 and ipv6 to cover all query types. Useful with running web server on this address to display the "blocked" page. |

!!! example

    ```yaml
    blocking:
      blockType: nxDomain
    ```

### Block TTL

TTL for answers to blocked domains can be set to customize the time (in **duration format**) clients ask for those
domains again. Default Block TTL is **6 hours**. It applies to every blocking mode that returns records (`zeroIP`,
`nxDomain` and custom IPs) and will affect how much time it could take for a client to be able to see the real IP
address for a domain after receiving the blocked response.

**For `zeroIP` and custom IP modes:** The TTL is applied to the returned A/AAAA records in the answer section.

**For `nxDomain` mode:** The TTL is applied to the SOA record in the authority section. Per [RFC 2308](https://www.rfc-editor.org/rfc/rfc2308),
Blocky includes an SOA record in NXDOMAIN responses to enable proper negative caching by stub resolvers.
The blockTTL value is used for both the SOA's TTL and its MINIMUM field, ensuring clients cache the
NXDOMAIN response for the configured duration.

**For `refused` mode:** The response carries no answer or authority records, so blockTTL has no effect. An OPT
record may still be present in the additional section for EDNS0 queries.

!!! example

    ```yaml
    blocking:
      blockType: 192.100.100.15, 2001:0db8:85a3:08d3:1319:8a2e:0370:7344
      blockTTL: 10s
    ```

### Lists Loading

See [Sources Loading](#sources-loading).

## Caching

Each DNS response has a TTL (Time-to-live) value. This value defines, how long is the record valid in seconds. The
values are maintained by domain owners, server administrators etc. Blocky caches the answers from all resolved queries
in own cache in order to avoid repeated requests. This reduces the DNS traffic and increases the network speed, since
blocky can serve the result immediately from the cache.

An answer is kept for the upstreams that gave it. With several [upstream groups](#upstream-groups), a name that
clients of groups with different upstreams ask for has an entry for each of these, and `caching.maxItemsCount` limits
the entries of all groups together.

With following parameters you can tune the caching behavior:

!!! warning

    Wrong values can significantly increase external DNS traffic or memory consumption.

| Parameter                     | Type            | Mandatory | Default value | Description                                                                                                                                                                                                                                                                                                                                                                                                    |
| ----------------------------- | --------------- | --------- | ------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| caching.minTime               | duration format | no        | 0 (use TTL)   | How long a response must be cached (min value). If <=0, use response's TTL, if >0 use this value, if TTL is smaller. Not used for a response whose answer or authority section has DNSSEC signatures (RRSIG records, which [DNSSEC validation](#dnssec-validation) requests with every query): such a response is cached for no longer than the smallest TTL of the records of these two sections, each signature counted with no more than the TTL that its zone signed and the time until it expires                                                                                                                                                                                                                                                                                            |
| caching.maxTime               | duration format | no        | 0 (use TTL)   | How long a response must be cached (max value). If <0, do not cache responses. If 0, use TTL. If > 0, use this value, if TTL is greater                                                                                                                                                                                                                                                                        |
| caching.maxItemsCount         | int             | no        | 0 (unlimited) | Max number of cache entries (responses) to be kept in cache (soft limit). Default (0): unlimited. Useful on systems with limited amount of RAM.                                                                                                                                                                                                                                                                |
| caching.prefetching           | bool            | no        | false         | if true, blocky will preload DNS results for often used queries (default: names queried more than 5 times in a 2 hour time window). Results in cache will be loaded again on their expire (TTL). This improves the response time for often used queries, but significantly increases external traffic. It is recommended to increase "minTime" to reduce the number of prefetch queries to external resolvers. With several [upstream groups](#upstream-groups), a result is loaded again from the upstreams that gave it. |
| caching.prefetchExpires       | duration format | no        | 2h            | Prefetch track time window                                                                                                                                                                                                                                                                                                                                                                                     |
| caching.prefetchThreshold     | int             | no        | 5             | Name queries threshold for prefetch                                                                                                                                                                                                                                                                                                                                                                            |
| caching.prefetchMaxItemsCount | int             | no        | 0 (unlimited) | Max number of domains to be kept in cache for prefetching (soft limit). Default (0): unlimited. Useful on systems with limited amount of RAM.                                                                                                                                                                                                                                                                  |
| caching.cacheTimeNegative     | duration format | no        | 30m           | Time how long negative results (NXDOMAIN response or empty result) are cached. A value of -1 will disable caching for negative results. The limit that `caching.minTime` describes for a response with DNSSEC signatures applies to a negative result too                                                                                                                                                                                                                                                                        |
| caching.exclude               | Regex list      | no        |               | Exclusions rules as regex expressions of domains that won't be cached at all. Such as: /lan$/ or /^.*\.host\.com$/                                                                                                                                                                                                                                                                                                 |

!!! example

    ```yaml
    caching:
      minTime: 5m
      maxTime: 30m
      prefetching: true
      exclude:
        - /.*\.lan$/
        - /.*\.local$/
        - /.*\.host\.com\.(jp|fr)$/
    ```

## Redis

Blocky can synchronize its cache and blocking state between multiple instances through redis.
Synchronization is disabled if no address is configured.

An instance gives its clients what another instance keeps only where both ask the same upstreams: the cached answers
of an [upstream group](#upstream-groups) are shared with the groups of other instances that have the same upstreams,
in the same order and with the same [strategy](#upstream-strategy), whatever these groups are called. Blocky compares
the upstreams as they are configured. An upstream that is configured by a host name, or by an address that every
instance has itself (such as `127.0.0.1`), can be another server for each instance, and its answers are shared all the
same.

When the upstreams of a group change, what Redis has from the upstreams of before is no longer given, and expires
there. The entries in Redis are in a form of blocky's own that can change with its version: instances of different
versions may not share their cached answers.

| Parameter                | Type            | Mandatory | Default value | Description                                                         |
| ------------------------ | --------------- | --------- | ------------- | ------------------------------------------------------------------- |
| redis.address            | string          | no        |               | Server address and port, a unix socket path (starting with `/`), or master name if sentinel is used |
| redis.username           | string          | no        |               | Username if necessary                                               |
| redis.password           | string          | no        |               | Password if necessary (supports `file:` — see tip below)            |
| redis.database           | int             | no        | 0             | Database                                                            |
| redis.required           | bool            | no        | false         | Connection is required for blocky to start                          |
| redis.connectionAttempts | int             | no        | 3             | Max connection attempts                                             |
| redis.connectionCooldown | duration format | no        | 1s            | Time between the connection attempts                                |
| redis.sentinelUsername   | string          | no        |               | Sentinel username if necessary                                      |
| redis.sentinelPassword   | string          | no        |               | Sentinel password if necessary (supports `file:` — see tip below)   |
| redis.sentinelAddresses  | string[]        | no        |               | Sentinel host list (Sentinel is activated if addresses are defined) |

!!! tip "Loading secrets from files"

    Any sensitive value — `redis.password`, `redis.sentinelPassword`, and
    `queryLog.target` — can be loaded from a file instead of being written
    inline. Set the value to `file:` followed by an absolute path:

    ```yaml
    redis:
      password: file:/run/secrets/redis_password
    ```

    The file's contents become the value (a single trailing newline is
    stripped). This suits Docker/Kubernetes secrets and lets you restrict
    access to each secret with file permissions.

!!! example

    ```yaml
    redis:
      address: redismaster
      username: usrname
      password: passwd
      database: 2
      required: true
      connectionAttempts: 10
      connectionCooldown: 3s
      sentinelUsername: sentUsrname
      sentinelPassword: sentPasswd
      sentinelAddresses:
        - redis-sentinel1:26379
        - redis-sentinel2:26379
        - redis-sentinel3:26379
    ```

## Prometheus

Blocky can expose various metrics for prometheus. To use the prometheus feature, the HTTP listener must be enabled (
see [Basic Configuration](#basic-configuration)).

| Parameter                    | Mandatory | Default value | Description                         |
| ---------------------------- | --------- | ------------- | ----------------------------------- |
| prometheus.enable            | no        | false         | If true, enables prometheus metrics |
| prometheus.path              | no        | /metrics      | URL path to the metrics endpoint    |
| prometheus.enableClientLabel | no        | true          | If true, the client name (or IP) is used as the `client` label on `blocky_query_total` and `blocky_client_response_total`. Set to `false` to collapse the label to a single `unknown` value (see [Prometheus](prometheus_grafana.md#prometheus-export)). |

!!! example

    ```yaml
    prometheus:
      enable: true
      path: /metrics
      enableClientLabel: true
    ```

## Statistics

Blocky can collect in-memory statistics over a rolling 24h window and serve them as JSON at
`GET /api/stats`, independent of Prometheus. To
use this feature, the HTTP listener must be enabled (see [Basic Configuration](#basic-configuration)).

The endpoint returns curated totals (`summary`), raw per-type breakdowns (response type, query type
and response code), a per-hour time series, top-20 domains / blocked-domains / clients, and current
list and cache gauges. Disabled by default; when disabled,
`GET /api/stats` returns HTTP 503.

| Parameter         | Mandatory | Default value | Description                                                       |
| ----------------- | --------- | ------------- | ----------------------------------------------------------------- |
| statistics.enable | no        | false         | If true, enables in-memory statistics and the /api/stats endpoint |

!!! example

    ```yaml
    statistics:
      enable: true
    ```

!!! note

    Clients are identified by their resolved name (see [client name lookup](#client-name-lookup)) and fall
    back to their IP when no name is available. Queries dropped by the
    [rate limiter](#rate-limiting-per-client-ip) are always attributed to the client IP: the limiter
    runs before the client name lookup, so that its bucket key stays the connection's source IP.

## HTTP/3 (DoH3) {#http3}

Serve DNS-over-HTTPS over HTTP/3 (RFC 9114). When enabled, Blocky
listens on UDP at the same addresses as `ports.https` and answers the
same endpoints as the HTTPS listener (DoH `/dns-query`, REST API,
Prometheus metrics, web UI).

| Parameter    | Type    | Mandatory | Default value | Description                                                   |
| ------------ | ------- | --------- | ------------- | ------------------------------------------------------------- |
| http3.enable | boolean | no        | false         | Enable the HTTP/3 listener. Requires `ports.https` to be set. |

**Notes:**

- The HTTP/3 listener uses TLS 1.3 (mandated by RFC 9001). The
  `minTlsServeVersion` config does not affect it.
- If `http3.enable` is true but `ports.https` is empty, Blocky logs a
  warning at startup and does not open any UDP listeners.
- If `ports.proxyProtocol` includes `https`, HTTP/3 is disabled because
  QUIC/UDP cannot carry a PROXY protocol header.
- When HTTP/3 is enabled, HTTPS responses include an `Alt-Svc: h3=...`
  header so capable clients can switch transports automatically.

**Example:**

```yaml
ports:
  https: 443
http3:
  enable: true
```

## Query logging

You can enable the logging of DNS queries (question, answer, client, duration etc.) to a daily CSV file (can be opened
in Excel or OpenOffice Calc) or MySQL/MariaDB database.

!!! warning

    Query file/database contains sensitive information. Please ensure to inform users, if you log their queries.

### Query log types

You can select one of following query log types:

- `mysql`: log each query in the external MySQL/MariaDB database
- `postgresql`: log each query in the external PostgreSQL database
- `timescale`: log each query in the external Timescale database
- `sqlite`: log each query in a local SQLite database file (no external DB needed)
- `csv`: log into CSV file (one per day)
- `csv-client`: log into CSV file (one per day and per client)
- `console`: log into console output
- `dnstap`: export client DNS query/response events via [dnstap](https://dnstap.info/) (Frame Streams over Unix socket or TCP)
- `none`: do not log any queries

#### Database query log

The database targets (`mysql`, `postgresql`, `timescale` and `sqlite`) buffer entries in memory and write them in batches, so DNS answers never wait on the database.

- If the database is slow or can't be opened (unreachable, wrong credentials, a schema that can't be migrated), blocky keeps the entries and retries in the background until they are written. This includes startup: such a database doesn't make blocky fall back to the console, though a malformed `target` still does.
- On shutdown, blocky writes what is left within its 10-second shutdown timeout, and logs how many entries it had to drop.
- A write that fails at commit is retried, although the database may have stored it: those entries are then stored again.
- Client names are stored as valid UTF-8 without control characters, cut to 191 characters. On MySQL and MariaDB, give the database the `utf8mb4` character set, which the table inherits; names it can't store are refused, and finding refused rows takes extra writes.
- On MySQL and MariaDB the driver sets no time limit on a commit. Add `readTimeout` to the `target` (e.g. `readTimeout=1m`) to have a connection that stops answering dropped and retried; no statement can then run longer than that, the retention cleanup included.
- Blocky holds about 32 MiB of entries in memory at most. Entries beyond that, and rows the database refuses, are dropped and counted in `blocky_query_log_entries_dropped_total` (see [Prometheus](prometheus_grafana.md)).

#### SQLite query log

The `sqlite` target stores the query log in a single local file (set via `queryLog.target`, e.g. `/var/lib/blocky/querylog.db`) — no external database is required. Blocky creates the file and its parent directory automatically.

!!! note
    The `sqlite` target is not available on every platform. It relies on a pure-Go SQLite driver that ships no code for some GOOS/GOARCH combinations, so it is **not** compiled in on:

    - all MIPS architectures (`mips`, `mipsle`, `mips64`, `mips64le`) and `loong64`
    - NetBSD other than `netbsd/amd64`, and OpenBSD other than `openbsd/amd64` and `openbsd/arm64`
    - Solaris and illumos

    Among the official release builds this affects **`linux/mips`, `linux/mipsle`, `linux/mips64`, `linux/mips64le`, `netbsd/arm`, `netbsd/arm64` and `openbsd/arm`**. On those builds, selecting `sqlite` fails at startup with a clear error message — use the `csv`, `mysql`, `postgresql` or `timescale` query log target instead. All other targets (including `linux/amd64`, `linux/arm`, `linux/arm64`, `windows/amd64` and `darwin`) support `sqlite`.

Set `queryLog.target` to a **plain filesystem path**. Do **not** prefix it with `file:` — for query-log targets that prefix means "read the target value from this file" (see the [Redis tip](#redis)), so `file:/var/lib/blocky/querylog.db` would be treated as a file to read the path *from*, not as the database itself.

Blocky opens the database in **WAL (Write-Ahead Logging) mode** automatically; you do not need to configure this. As a result the database is written as three files next to each other: `querylog.db`, `querylog.db-wal` and `querylog.db-shm`. When running in Docker, mount the **directory** (not just the `.db` file) as a volume so all three files persist, and include all three in any backup.

WAL requires a normal local filesystem. It is **not** supported on network filesystems (NFS, SMB/CIFS); placing the database on a network share can cause lock errors or corruption, so use local/block storage.

Retention (`logRetentionDays`) works the same as for the other database targets: entries older than the limit are deleted. Note that SQLite does not hand freed space back to the operating system on its own, so the `.db` file does not shrink after a deletion — the space is reused for new entries. Run `VACUUM` manually if you need to reclaim disk space.

##### Reading the SQLite query log from external tools

You can read the database with the `sqlite3` CLI, DB Browser for SQLite, a Grafana SQLite data source, or your own script:

- Reading **while Blocky is running** is safe — WAL lets a reader run concurrently with Blocky's writes without blocking. Open the database **read-only** (ideally with a `busy_timeout`) so your tool never interferes with Blocky.
- Open the **live database file in place**, with the `-wal`/`-shm` sidecar files present. The newest entries may still be in the `-wal` file before they are checkpointed into the main `.db`, so a WAL-aware open is required to see them.
- **Do not copy only `querylog.db`** for offline reading — you would miss un-checkpointed rows. Instead copy all three files together, run `PRAGMA wal_checkpoint(TRUNCATE);` first, or use `sqlite3 querylog.db ".backup backup.db"` (or `VACUUM INTO`).
- Use a tool with WAL support (a modern `sqlite3` CLI does).

#### CSV query log

The `csv` and `csv-client` targets write one tab-separated file per day into the directory set via `queryLog.target`.
The `csv` target writes a single file, `<YYYY-MM-DD>_ALL.log`; `csv-client` writes one file per day and client,
`<YYYY-MM-DD>_<client>.log`.

The files have no header row, and every row has the same 12 tab-separated columns:

| Column              | Content                                                                                                          |
| ------------------- | ---------------------------------------------------------------------------------------------------------------- |
| 1. Timestamp        | Start of the query, `YYYY-MM-DD HH:MM:SS`, in the server's local time                                            |
| 2. Client IP        | Origin IP of the request; `0.0.0.0` when `clientIP` logging is disabled                                          |
| 3. Client names     | Resolved client names, `; `-separated; `none` when `clientName` logging is disabled                              |
| 4. Duration         | Processing time in milliseconds; `0` when `duration` logging is disabled                                         |
| 5. Response reason  | Why the response was sent, e.g. `RESOLVED`, `CUSTOM DNS` or `BLOCKED (ads: *.example.com)`                       |
| 6. Question name    | Queried domain, obfuscated under `log.privacy`; empty when `question` logging is disabled                        |
| 7. Answer           | Returned DNS answers, obfuscated under `log.privacy`; empty when `responseAnswer` logging is disabled            |
| 8. Response code    | DNS response code, e.g. `NOERROR`, `NXDOMAIN`; empty when `responseReason` logging is disabled                   |
| 9. Response type    | Blocky response type, e.g. `RESOLVED`, `CACHED` or `BLOCKED`; empty when `responseReason` logging is disabled    |
| 10. Question type   | Queried record type, e.g. `A`, `AAAA`; empty when `question` logging is disabled                                 |
| 11. Blocky instance | Hostname of the Blocky instance that answered the query                                                          |
| 12. Transport       | Transport the query arrived on: `udp`, `tcp`, `tls`, `http`, `https`, `http3` or `api`; empty when `transport` logging is disabled |

The `queryLog.fields` setting does not change the column count: a disabled field is logged as an empty or zero value.

!!! warning
    Blocky always appends to the file of the current day. For blocky updates that append new log fields, it is
    recommended to rotate the current day's log file before starting the new version, so the columns stay consistent
    within each log file.

#### dnstap query log

The `dnstap` target streams structured DNS events to an external collector (e.g. `dnstap-read`, SIEM pipelines). Each resolved client query is sent as a dnstap `CLIENT_RESPONSE` frame containing wire-format query and response messages.

Blocky encodes client names as JSON in the frame's optional `extra` field, for example `{"clientNames":["laptop.example","workstation.example"]}`.
If a name lookup fails, `clientNames` can contain the client's IP address instead. Blocky omits `extra` when the list is empty.

Set `queryLog.target` to:

- `unix:/var/run/dnstap.sock` — Unix domain socket
- `tcp://127.0.0.1:6000` — TCP listener
- `/var/run/dnstap.sock` — bare path, treated as Unix socket

`queryLog.fields` and `queryLog.logRetentionDays` do not apply (streaming export, not stored rows/files). `queryLog.flushInterval` controls socket write batching.

!!! note
    dnstap exports full DNS messages and client identifiers. `log.privacy` does not obfuscate them, and excluding `clientName` from `queryLog.fields` does not suppress `clientNames`.

!!! note
    sustained non-zero values mean export loss.

### Query log fields

You can choose which information from processed DNS request and response should be logged in the target system. You can define one or more of following fields:

- `transport`: the transport the request arrived on: `udp`, `tcp`, `tls` (DNS over TLS), `http`, `https`, `http3` (DNS over HTTP/3), or `api` (for synthetic queries)
- `clientIP`: origin IP address from the request
- `clientName`: resolved client name(s) from the origins request
- `responseReason`: reason for the response (e.g. from which upstream resolver), response type and code. For blocked
  queries the reason also names the matched rule per group, e.g. `BLOCKED (ads: *.docler.com)`, so you can tell which
  denylist entry caused the block. With `log.privacy` enabled, only the group names are logged, e.g. `BLOCKED (ads)`
- `responseAnswer`: returned DNS answer
- `question`: DNS question from the request
- `duration`: request processing time in milliseconds

The timestamp of the query and the hostname of the blocky instance are always logged, regardless of the `fields` setting.

!!! hint
    If not defined, blocky will log all available information. The `fields` setting does not apply to the `dnstap` target.

!!! note
    dnstap records the transport as its own `socket_protocol`: DNS over TLS as `DOT`, DNS over HTTPS (including HTTP/3) as `DOH`,
    and plain DNS as `UDP`/`TCP`. Plaintext HTTP is reported as `DOH` because the DNS message format is
    identical to RFC 8484 (DOH). Synthetic API queries fall back to `TCP`.

Configuration parameters:

| Parameter                 | Type                                                                                 | Mandatory | Default value | Description                                                                                   |
| ------------------------- | ------------------------------------------------------------------------------------ | --------- | ------------- | --------------------------------------------------------------------------------------------- |
| queryLog.type             | enum (mysql, postgresql, timescale, sqlite, csv, csv-client, console, dnstap, none (see above)) | no        |               | Type of logging target. Console if empty                                                      |
| queryLog.target           | string                                                                               | no        |               | directory for writing the logs (for csv), database file path (for sqlite), database url (for mysql, postgresql or timescale), or dnstap socket address (`unix:…`, `tcp://…`, or bare `/path`); supports `file:` for database URLs — see [Redis tip](#redis) |
| queryLog.logRetentionDays | int                                                                                  | no        | 0             | if > 0, deletes log files/database entries which are older than ... days; not used for dnstap   |
| queryLog.creationAttempts | int                                                                                  | no        | 3             | Max attempts to create specific query log writer; an unreachable database is retried in the background instead (see [Database query log](#database-query-log)) |
| queryLog.creationCooldown | duration format                                                                      | no        | 2s            | Time between the creation attempts                                                            |
| queryLog.fields           | list enum (clientIP, clientName, responseReason, responseAnswer, question, duration, transport) | no        | all           | which information should be logged; ignored for dnstap                                        |
| queryLog.flushInterval    | duration format                                                                      | no        | 30s           | Interval to write buffered entries in bulk to the database (mysql/postgresql/timescale/sqlite; also as soon as 1,000 are buffered) or dnstap socket batching |
| queryLog.ignore.sudn      | bool                                                                                 | no        | false         | if true, queries answered as Special Use Domain Names (SUDN) are not logged                   |
| queryLog.ignore.domains   | list of string                                                                       | no        |               | domains excluded from the query log; each entry is matched against the query name as an exact domain, a `*.wildcard`, or a `/regex/` (exact domains and wildcards are stored as hashes, see [Storage of entries](#storage-of-entries)) |
| queryLog.ignore.clients   | list of string                                                                       | no        |               | clients excluded from the query log; each entry is a client IP, a CIDR, or a client name, which can use `*` and `?` wildcards as in `clientGroupsBlock`. Their queries are still resolved, filtered and counted in the metrics |

!!! hint

    Please ensure, that the log directory is writable or database exists. If you use docker, please ensure, that the directory is properly
    mounted (e.g. volume)

### Database URLs

To connect to a database, you must provide a URL like value for `target`. The exact format and supported parameters depends on the DB type.
Parsing is handled not by Blocky, but third-party libraries, therefore the full documentation is external.

| Database   | Full docs                                                                                       | Format                                                                                   | Example                                                              |
| ---------- | ----------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------- | -------------------------------------------------------------------- |
| MySQL      | [Go MySQL driver Data Source Name](https://github.com/go-sql-driver/mysql#dsn-data-source-name) | `[username[:password]@][protocol[(host[:port])]]/dbname[?param1=value1[&paramN=valueN]]` | `username:password@tcp(localhost:3306)/blocky_query_log?timeout=15s` |
| PostgreSQL | [pgx.ParseConfig](https://pkg.go.dev/github.com/jackc/pgx/v5/pgconn#ParseConfig)                | `postgres://[username[:password]@][host[:port]]/dbname[?param1=value1[&paramN=valueN]]`  | `postgres://username@localhost:5432/blocky_query_log`                |
| Timescale  | See PostgreSQL above                                                                            |                                                                                          |                                                                      |

!!! note

    For increased security, it is recommended to configure the password for a PostgreSQL/Timescale connection via the `PGPASSFILE` environment variable.

### Examples

!!! example
**CSV format with limited logging information**

    ```yaml
    queryLog:
      type: csv
      target: /logs
      logRetentionDays: 7
      fields:
      - clientIP
      - duration
      flushInterval: 30s
    ```

!!! example
    **MySQL Database**

    ```yaml
    queryLog:
      type: mysql
      target: 'username:password@tcp(localhost:3306)/blocky_query_log?charset=utf8mb4&parseTime=True&loc=Local&timeout=15s'
      logRetentionDays: 7
    ```

!!! example
    **dnstap export**

    ```yaml
    queryLog:
      type: dnstap
      target: unix:/var/run/dnstap.sock
      flushInterval: 30s
      ignore:
        sudn: true
    ```

!!! example
    **Ignore noisy domains**

    ```yaml
    queryLog:
      type: postgresql
      target: postgres://user:password@db:5432/blocky_query_log
      ignore:
        sudn: true
        domains:
          - "*._dns-sd._udp.home"
          - "db._dns-sd._udp.home"
          - "/\\.in-addr\\.arpa$/"
          - "apple.com"
    ```

!!! example
    **Ignore noisy clients**

    A router or access point that checks its internet connection every few seconds can fill the log.
    Its queries are still answered and filtered as usual; they just aren't written to the log.

    ```yaml
    queryLog:
      type: mysql
      target: 'username:password@tcp(localhost:3306)/blocky_query_log'
      ignore:
        clients:
          - 192.168.178.1      # client IP
          - 192.168.178.64/28  # CIDR
          - "*-ap"             # client name, wildcards allowed
    ```

## Hosts file

You can enable resolving of entries, located in local hosts file.

If several lines have the same IP address, a reverse lookup of that address returns the names of all of them, up to 100
names. A name that is on lines for several IPv4 addresses is returned only for the one that a lookup of the name
returns. The same applies to IPv6 addresses.

Configuration parameters:

| Parameter                | Type                           | Mandatory | Default value | Description                                     |
| ------------------------ | ------------------------------ | --------- | ------------- | ----------------------------------------------- |
| hostsFile.sources        | list of string                 | no        |               | Host files (e.g. /etc/hosts on Linux)           |
| hostsFile.hostsTTL       | duration (no units is minutes) | no        | 1h            | TTL                                             |
| hostsFile.filterLoopback | bool                           | no        | false         | Filter loopback addresses (127.0.0.0/8 and ::1) |
| hostsFile.loading        |                                | no        |               | See [Sources Loading](#sources-loading)         |

!!! example

    ```yaml
    hostsFile:
      sources:
        - /etc/hosts
      hostsTTL: 1h
      loading:
        refreshPeriod: 30m
        strategy: fast
    ```

## Deliver EDE codes as EDNS0 option

DNS responses can be extended with EDE codes according to [RFC8914](https://datatracker.ietf.org/doc/rfc8914/).

For blocked queries the EDE extra text carries the same reason as the query log, including the matched group and rule
(e.g. `BLOCKED CNAME (ads: *.docler.com)`), so a client that requests EDE information learns which denylist entry caused
the block.

The EDE code of Blocky is added beside the extended DNS errors that the reply of an upstream came with, which are
[passed on](#edns-options) with `upstream` at the start of their text: "Senders MAY include more than one EDE option"
([RFC 8914 §3](https://www.rfc-editor.org/rfc/rfc8914#section-3)). So the answer of a
[conditional](#conditional-dns-resolution) upstream, or a [DNS64](#dns64) answer, can have both. A failure reply of an
upstream has only the upstream's.

Configuration parameters:

| Parameter  | Type | Mandatory | Default value | Description                                         |
| ---------- | ---- | --------- | ------------- | --------------------------------------------------- |
| ede.enable | bool | no        | false         | If true, DNS responses are delivered with EDE codes |

!!! example

    ```yaml
    ede:
      enable: true
    ```

## EDNS Client Subnet options

EDNS Client Subnet (ECS) configuration parameters:

| Parameter          | Type | Mandatory | Default value | Description                                                                                   |
| ------------------ | ---- | --------- | ------------- | --------------------------------------------------------------------------------------------- |
| ecs.useAsClient    | bool | no        | false         | Use ECS information if it is present with a netmask is 32 for IPv4 or 128 for IPv6 as CientIP |
| ecs.forward        | bool | no        | false         | Forward ECS option to upstream                                                                |
| ecs.ipv4Mask       | int  | no        | 0             | Add ECS option for IPv4 requests if mask is greater than zero (max value 32)                  |
| ecs.ipv6Mask       | int  | no        | 0             | Add ECS option for IPv6 requests if mask is greater than zero (max value 128)                 |
| ecs.sendUnroutable | bool | no        | false         | Send unroutable subnets upstream too: private, shared, link-local, loopback, documentation    |

The ECS option of a client's own query is sent on to the upstream only if `ecs.forward` is set. Without it the option
is removed, also when no `ecs` option is set at all, and a mask for the address family of the client sets the subnet
of the client's address in its place. An option with a prefix length of 0 names no subnet and asks that none be added:
it is sent on with every setting, with the address family of the upstream's address
([RFC 7871 §7.1.2](https://www.rfc-editor.org/rfc/rfc7871#section-7.1.2)). An option that is sent on has a scope of 0,
whatever scope the client gave it ([RFC 7871 §6](https://www.rfc-editor.org/rfc/rfc7871#section-6)).

The address family of an option is the one that its FAMILY field names
([RFC 7871 §6](https://www.rfc-editor.org/rfc/rfc7871#section-6)). An IPv4-mapped address in an option of the IPv6
family is an IPv6 address: `ecs.ipv6Mask` sets its subnet, also when `ecs.useAsClient` took it for the client's.

The subnet that goes to the upstream has no longer prefix than the ECS option that the query came with
([RFC 7871 §7.1.1](https://www.rfc-editor.org/rfc/rfc7871#section-7.1.1)): a mask shortens the prefix of an option
that is sent on and never lengthens it, and the subnet that a mask adds from the client's address has at most the
prefix of the client's own option, if that is one of the same address family.

An option that is sent on (`ecs.forward`) has at most 24 bits of an IPv4 address and 56 bits of an IPv6 address, so
that the upstream does not learn the address of a single client
([RFC 7871 §11.1](https://www.rfc-editor.org/rfc/rfc7871#section-11.1)). A mask for the address family of the option
is the longest prefix in their place, and it may be longer: with `ecs.forward` and `ecs.ipv4Mask: 32` a client's
option with a prefix of 32 bits is sent on whole.

The subnet of an unroutable address does not go to the upstream: resolvers "SHOULD at least treat unroutable
addresses, such as some of the address blocks defined in [RFC6890], as equivalent to the Recursive Resolver's own
identity" ([RFC 7871 §11.3](https://www.rfc-editor.org/rfc/rfc7871#section-11.3)). Unroutable is an address of a block
that the IANA special-purpose address registries
([IPv4](https://www.iana.org/assignments/iana-ipv4-special-registry),
[IPv6](https://www.iana.org/assignments/iana-ipv6-special-registry)) have as not globally reachable: the private
(`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `fc00::/7`), shared (`100.64.0.0/10`), link-local, loopback and
documentation (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32`) addresses among them, and an
IPv4-mapped address in an option of the IPv6 family. That holds for the address of a client that a mask would make a
subnet of, and for a client's option that `ecs.forward` would send on. Such a query goes to the upstream without the
option, as one of blocky's own: an upstream that adds a subnet itself adds blocky's, and all such clients of an
[upstream group](#upstream-groups) share one answer in the [cache](#caching). With `ecs.sendUnroutable: true` such an
address goes to the upstream as every other does. A blocky in front of another one needs that, to tell the other one
the addresses of its clients, which `ecs.useAsClient` takes there. The setting is one for the instance: without it an
internal upstream gets no subnet of such a client either, a [conditional](#conditional-dns-resolution) one included;
with it a public upstream gets them all. [Clients with private addresses](#clients-with-private-addresses) has an
example of each.

A query with an ECS option that is not used is refused
([RFC 7871 §7.5](https://www.rfc-editor.org/rfc/rfc7871#section-7.5)), in two cases:

- An `ecs` option is set, `ecs.forward` is not, and the option names another network than the one of the client's
  address. The client's address is the one that the query came from, or the address of the option itself when
  `ecs.useAsClient` took it.
- `ecs.useAsClient` is set, and the option names a subnet and not one address. Blocky tells clients apart by an
  address, and a subnet is "too little address information" for that. This holds with `ecs.forward` too, and for a
  subnet that holds the address that the query came from: the answer would be one for that address and go back as
  one for the subnet, and a resolver in front would give it from its cache to every client of the subnet.

The reply is REFUSED, whatever would have answered the query: it is one of the
[queries that Blocky refuses](#queries-that-blocky-refuses), with the response type `ECSREFUSED` in the
[statistics](#statistics). Not refused are an option with a prefix length of 0, an option with a prefix and no address
bits, and, without `ecs.useAsClient`, an option for a network that holds the client's address. When no `ecs` option is
set, the option is ignored. A forwarder in front of blocky that sends the subnets of its own clients needs
`ecs.forward` on a blocky without `ecs.useAsClient`. In front of one with `ecs.useAsClient` it has to send the full
address of each client (`ecs.ipv4Mask: 32` and `ecs.ipv6Mask: 128` on a blocky in front).

A query that goes to the upstream with an ECS option, the client's own or the one that a mask sets, gets an answer
that the upstream may give for that subnet only. The [cache](#caching) keeps an answer for the network that it is
for, which the scope of its reply says ([RFC 7871 §7.3.1](https://www.rfc-editor.org/rfc/rfc7871#section-7.3.1)):

- With a scope above 0 it is for the network of that many bits of the subnet. A scope that is longer than the prefix of
  the subnet makes it an answer for the queries with that very subnet.
- With a scope of 0 it is for every subnet of the address family, and without an ECS option in the reply for all
  clients, also for those whose query goes without the option
  ([RFC 7871 §7.3](https://www.rfc-editor.org/rfc/rfc7871#section-7.3)).
- A reply that has no record in its answer section (NXDOMAIN, or no data of the type) is tied to no network: with the
  scope of one it is for all clients too ([RFC 7871 §7.3.1](https://www.rfc-editor.org/rfc/rfc7871#section-7.3.1),
  [§7.4](https://www.rfc-editor.org/rfc/rfc7871#section-7.4)). A scope that is longer than the prefix of the subnet, or
  the full prefix of a subnet that is one address, names no network: such a reply is for the queries with that very
  subnet, as an answer is.
- The answer to a query with a prefix length of 0 is one for such queries only, and so is the answer to a query
  without the option, or with one that is not sent on, for the queries without it.
- A subnet that has a prefix and no address bits names no network: the upstream answers such a query for one that it
  chose ([RFC 7871 §7.3](https://www.rfc-editor.org/rfc/rfc7871#section-7.3)). With a scope above 0 its answer is one
  for such queries only, and such a query gets no answer that a subnet with address bits got with a scope above 0.

A query gets the answer to a query with its own subnet, or else the one for the longest network that holds its
subnet ([RFC 7871 §7.3.2](https://www.rfc-editor.org/rfc/rfc7871#section-7.3.2)), and asks the upstream if there is
none. For one name and type the answers of 100 subnets of each address family are kept
([RFC 7871 §11.3](https://www.rfc-editor.org/rfc/rfc7871#section-11.3)): the answer for a further subnet is not kept
until one of them has expired. Each is an entry of the cache (`caching.maxItemsCount`), and so is the list of them
that a name has: when a full cache drops that list before the answers, the name can keep more for a time, and the
cache never more than its limit. Prefetching renews an answer with the subnet that it was asked for with, and
counts the queries that each subnet's answer is given to on their own (`caching.prefetchThreshold`).

An upstream can refuse a query for its client subnet (REFUSED), for example for a prefix that is longer than it takes.
Blocky then asks that upstream again with an ECS option that has no address, a prefix length of 0
([RFC 7871 §7.1.3](https://www.rfc-editor.org/rfc/rfc7871#section-7.1.3)), so that the upstream adds no subnet of
Blocky's own address either. The answer is one for the queries with that very subnet, also when it is NXDOMAIN or has
no data: for another subnet the upstream is asked with it.

A reply of an upstream whose ECS option names another subnet than its query had is not taken
([RFC 7871 §7.3](https://www.rfc-editor.org/rfc/rfc7871#section-7.3)), and neither is one with more than one ECS
option to a query that has the option, or one to any query with more than one OPT record or with an OPT record
outside its additional section ([RFC 6891 §6.1.1](https://www.rfc-editor.org/rfc/rfc6891#section-6.1.1)): that
upstream has given no reply to the query. Of a reply to a query without the option no ECS option is read.

The reply to a query without an ECS option has none, and the reply to a query with an ECS option has that option
([RFC 7871 §7.2.2](https://www.rfc-editor.org/rfc/rfc7871#section-7.2.2)). A query that Blocky
[refuses](#queries-that-blocky-refuses) for its OPT record gets Blocky's own OPT record, without the option. The scope
of the option is never wider than the network within which blocky gives the same answer to another client
([RFC 7871 §7.2.1](https://www.rfc-editor.org/rfc/rfc7871#section-7.2.1)):

- the whole prefix, when the option names, with a full prefix, the address of the client that blocky answered: the
  address that the query came from, or the one that `ecs.useAsClient` took from the option. What blocky does by
  client, such as blocking, is for that address alone;
- the prefix of the address block of an unroutable address, when blocky asked for that address as for itself: the
  client's upstreams have one answer for every address of the block
  ([RFC 7871 §10](https://www.rfc-editor.org/rfc/rfc7871#section-10)), so the scope is 8 for `10.1.2.0/24`. It is an
  answer for that block, and what follows holds for it as for an upstream's;
- 0, which says every address of the family, only where the answer is tied to no network: no subnet went to the
  upstream for another reason, the upstream's answer has a scope of 0, or the reply has no answer and is for all
  clients, as a failure to any other client;
- one bit more than the prefix of the option, or its whole prefix if that is one address, when the reply has no
  answer and is for the queries with one subnet alone: it is then for those with this option alone;
- that of the upstream's answer, when that was made for the network of the option, a part of it or one around it:
  with `ecs.forward`, or with a mask and an option for the client's own network, also when the answer comes from
  the cache;
- the prefix of the subnet that went to the upstream, and no more than the option's own, when the answer was made
  for another network than the option names: a mask's subnet in the place of the client's, or a subnet that has
  none of the option's address bits left, and for an option of the other address family its whole prefix.

An option that names a prefix and no address is told the address that its answer was made for, within its prefix,
with the scope of that answer, or the scope that a reply without an answer has
([RFC 7871 §7.3](https://www.rfc-editor.org/rfc/rfc7871#section-7.3)): the subnet that a mask sent, with
`ecs.forward` the address in the upstream's reply, or the block of an unroutable address. A failure reply tells it
no address.

### Clients with private addresses

What blocky itself does by client is the same with and without `ecs.sendUnroutable`: it goes by the address of the
client, whether or not a subnet of that address goes to the upstream. The setting decides what the upstream can tell.
Without it the queries of all clients with unroutable addresses arrive there without a subnet, as queries of blocky
itself, and an upstream that tells clients apart by the subnet has one client where it had many. A second blocky with
`ecs.useAsClient` is such an upstream.

!!! example

    Two instances in a row. The one in front tells the one behind the full address of each client, and the one behind
    blocks by client:

    ```yaml
    # the one in front
    upstreams:
      groups:
        default:
          - 192.0.2.53 # the one behind, and no other upstream
    ecs:
      ipv4Mask: 32
      ipv6Mask: 128
      sendUnroutable: true
    ```

    ```yaml
    # the one behind
    ecs:
      useAsClient: true
    blocking:
      clientGroupsBlock:
        default:
          - ads
        192.168.178.21:
          - ads
          - adult
    ```

    With `ecs.sendUnroutable: true` the one behind gets `192.168.178.21/32` with the queries of that client and
    answers them with its groups. Without it the one in front sends no subnet of that client, and the one behind
    takes the address of the one in front for the client of every such query: `192.168.178.21` gets the groups of
    that address, `default` here, and is no longer blocked by **adult**. The same holds for everything else that the
    one behind does by client, such as its [upstream groups](#upstream-groups). Clients with routable addresses are
    told apart with and without the setting.

    To upgrade such a pair from a version without `ecs.sendUnroutable`, upgrade the one behind first, which needs no
    new setting, and then the one in front, with `ecs.sendUnroutable: true` added to its configuration in the same
    step. A version without the setting does not start with it in its configuration.

The setting is one for the instance: an instance sends the subnets of such clients to every upstream that it has, a
[conditional](#conditional-dns-resolution) one included, or to none. It reaches no further than the upstreams of that
instance, so which upstreams get these subnets is a matter of which instance has the setting. In the example above
only the one behind gets them: its own upstreams get no subnet of a client with an unroutable address, as it has no
such setting.

!!! example

    An internal upstream that is to get the subnets of such clients, and a public one that is not. The instance that
    the clients ask has the setting and the internal upstream, and asks a second instance for every other name:

    ```yaml
    # the instance that the clients ask
    upstreams:
      groups:
        default:
          - 192.0.2.54 # the second instance, and no other upstream
    conditional:
      mapping:
        internal.example: 192.0.2.10
    ecs:
      ipv4Mask: 24
      sendUnroutable: true
    ```

    ```yaml
    # the second instance
    upstreams:
      groups:
        default:
          - tcp-tls:dns.example
    ecs:
      forward: true
    ```

    The upstream of `internal.example` gets `192.168.178.0/24` with a query of the client `192.168.178.21`. The
    second instance gets that subnet with the other queries of that client, answers them as its own and sends no
    subnet on; the subnet of a client with a routable address goes on to its upstream. Without `ecs.forward` the
    second instance sends no client's subnet on.

## EDNS options

An EDNS option is between the two hosts of one message
([RFC 6891 §6.1.1](https://www.rfc-editor.org/rfc/rfc6891#section-6.1.1)). Blocky sends an option of a client's query
on to an upstream, and passes an option of an upstream's reply on to the client, only where the RFC of the option has a
resolver do so:

- DAU, DHU and N3U ([RFC 6975](https://www.rfc-editor.org/rfc/rfc6975#section-4.2)) go to the upstream; with
  `dnssec.validate` they go with what Blocky's own validator supports added to the client's list
- the key tag ([RFC 8145](https://www.rfc-editor.org/rfc/rfc8145#section-4.2)) goes to the upstream with a DNSKEY query;
  with `dnssec.validate` the key tags of Blocky's own trust anchors for that zone go beside a client's list that differs
- extended DNS errors ([RFC 8914](https://www.rfc-editor.org/rfc/rfc8914#section-3)) go to the client, with `upstream`
  at the start of their text, which tells them from Blocky's own, and with no more than 200 octets of text, as
  Blocky's own have

Every other option stays on its hop: DNS cookies, the TCP keepalive timeout, padding, NSID and the other options that
have an RFC, and every option that has none, such as a vendor's or one for local use. The client subnet is not part of
this rule: the [ECS settings](#edns-client-subnet-options) decide about it. The OPT record of a reply is Blocky's own,
with its payload size and the DO bit of the query.

A setup that relies on an option without an RFC going through, for example a device identifier that a router adds for
a filtering upstream, names its code:

| Parameter           | Type        | Mandatory | Default value | Description                                                                                                                                |
| ------------------- | ----------- | --------- | ------------- | ------------------------------------------------------------------------------------------------------------------------------------------ |
| edns.forwardOptions | list of int | no        | empty         | Codes of EDNS options without an RFC that go to an upstream with a client's query, and back to the client with the upstream's answer to it |

!!! example

    ```yaml
    edns:
      forwardOptions:
        - 20292
    ```

A query that carries an option that is named here is neither answered from the cache nor kept in it, as the upstream
may answer by the value of the option. Where a router adds such an option to every query, nothing is cached for the
clients behind it.

A failure reply of an upstream passes on no option but its extended DNS errors, and a reply from the cache has no
option of the upstream's: an OPT record is not cached
([RFC 6891 §6.1.1](https://www.rfc-editor.org/rfc/rfc6891#section-6.1.1)).

A reply that would be longer than the client takes over UDP goes without its extended DNS errors, Blocky's own too, and
without an option that is named here: "servers SHOULD truncate messages by dropping EDE options before dropping other
data from packets" ([RFC 8914 §3](https://www.rfc-editor.org/rfc/rfc8914#section-3)). It has the TC bit set if it lost
an extended DNS error, and the client that asks again over TCP gets them all. The loss of an option that is named here
does not set it ([RFC 2181 §9](https://www.rfc-editor.org/rfc/rfc2181#section-9)).

An option that has an RFC cannot be named: Blocky does with it what its RFC says. The codes that are refused follow the
[IANA registry](https://www.iana.org/assignments/dns-parameters/dns-parameters.xhtml#dns-parameters-11): when an option
gets an RFC, a later release of Blocky refuses its code, and a configuration that names it has to drop it.

## Special Use Domain Names

SUDN (Special Use Domain Names) are always enabled by default as they are required by various RFCs.
Some RFCs have optional recommendations, which are configurable as described below.
However, you can completely deactivate the blocking of SUDN by setting enable to false.
Warning! You should only disable this if your upstream DNS server is local, as it shouldn't be disabled for remote upstreams.

This also covers [RFC 9462 (Discovery of Designated Resolvers)](https://www.rfc-editor.org/rfc/rfc9462): queries
for any name in `resolver.arpa.` (e.g. `_dns.resolver.arpa.`) are answered locally with NODATA and never
forwarded upstream. Without this, stub resolvers (notably recent iOS/Android) can pick up a DDR answer from the
upstream and silently upgrade to that upstream, bypassing blocky.

The following zones from the [IANA Locally-Served DNS Zones
registry](https://www.iana.org/assignments/locally-served-dns-zones/) are answered locally as empty zones ([RFC
6303](https://www.rfc-editor.org/rfc/rfc6303)): the private and shared IPv4 reverse zones (`10.in-addr.arpa.`,
`16.172.in-addr.arpa.` to `31.172.in-addr.arpa.`, `168.192.in-addr.arpa.`, `64.100.in-addr.arpa.` to
`127.100.in-addr.arpa.`), the link-local reverse zones (`254.169.in-addr.arpa.`, `8.e.f.ip6.arpa.` to
`b.e.f.ip6.arpa.`), the loopback reverse zones (`127.in-addr.arpa.` and the zone of `::1`), the other reverse zones of
the registry (`0.in-addr.arpa.`, `255.255.255.255.in-addr.arpa.`, the zone of `::`, `d.f.ip6.arpa.` for locally assigned
unique local addresses, and the documentation prefixes `2.0.192.in-addr.arpa.`, `100.51.198.in-addr.arpa.`,
`113.0.203.in-addr.arpa.` and `8.b.d.0.1.0.0.2.ip6.arpa.`), `home.arpa.` ([RFC
8375](https://www.rfc-editor.org/rfc/rfc8375)) and `service.arpa.` ([RFC 9665](https://www.rfc-editor.org/rfc/rfc9665),
used by Thread and Matter devices). The zone apex holds only an SOA record, every name below it is NXDOMAIN, and
negative answers carry the zone's SOA with a TTL of 5 minutes, so downstream caches can cache them. In the loopback
reverse zones, the reverse names of `127.0.0.1` and `::1` hold `PTR localhost.`, and they and the names above them
exist. A name in these zones that [custom DNS](#custom-dns) or the [hosts file](#hosts-file) has records for exists,
including the reverse name of its address and a name that a custom DNS `rewrite` maps to it: queries for its other types
get NODATA instead. The names above it in the zone exist as well, and so do the names above a zone mapped with
`conditional`, directly or through a `rewrite`, and the keys of a `rewrite` of `conditional` or custom DNS with the
names above them: they get NODATA rather than NXDOMAIN. For `home.arpa.` and `service.arpa.`, DS queries for the zone
apex are forwarded, as their RFCs require, so DNSSEC-validating clients receive the parent zone's proof that the zones
are unsigned. For the reverse zones they are answered locally with NODATA, because many public resolvers answer them
without that proof. DNSSEC-validating clients behind blocky need these reverse zones as negative trust anchors or local
zones, which most validators configure by default.

If a local server answers one of these zones, for example a router for the reverse zone of its LAN, or a Thread border
router acting as SRP registrar for `default.service.arpa.`, map the zone to it with
[`conditional`](#conditional-dns-resolution). Conditional mappings take precedence over this handling, so the rest of
the special-use domain protection stays enabled. With `fallbackUpstream`, a query that the mapped server fails to answer
(no reply, SERVFAIL or REFUSED) gets that failure rather than the zone's negative answer, which downstream caches would
keep after the server has recovered. Custom DNS with `fallbackUpstream` does the same for an alias whose target fails.

Configuration parameters:

| Parameter                           | Type | Mandatory | Default value | Description                                                                                   |
| ----------------------------------- | ---- | --------- | ------------- | --------------------------------------------------------------------------------------------- |
| specialUseDomains.rfc6762-appendixG | bool | no        | true          | Block TLDs listed in [RFC 6762 Appendix G](https://www.rfc-editor.org/rfc/rfc6762#appendix-G) |
| enable                              | bool | no        | true          | completely disable or enable SUDN blocking                                                    |

!!! example

    ```yaml
    specialUseDomains:
      rfc6762-appendixG: true
    ```

!!! example

    ```yaml
    specialUseDomains:
      enable: false
    ```

## DNSSEC validation

DNSSEC (Domain Name System Security Extensions) provides cryptographic authentication of DNS data to protect against cache poisoning, man-in-the-middle attacks, and DNS spoofing. When enabled, Blocky validates DNSSEC signatures on DNS responses and ensures the chain of trust from the root zone to the queried domain.

### Overview

When DNSSEC validation is enabled, Blocky will:

- Set the DNSSEC OK (DO) bit on all upstream queries to request DNSSEC records
- Validate cryptographic signatures (RRSIG records) in DNS responses
- Verify the chain of trust from root to the queried domain using DNSKEY and DS records
- Validate authenticated denial of existence using NSEC/NSEC3 records for NXDOMAIN and NODATA responses, taking them only from the zone that holds the name (RFC 4035 §5.4, RFC 6840 §4.1). A NODATA response needs a record that lists neither the queried type nor CNAME (RFC 6840 §4.3)
- Accept what a wildcard gives a name, a record set or the answer that it has no data of the type, only with the NSEC/NSEC3 proof that the name does not exist and that this wildcard is the one that answers for it, and an NXDOMAIN response only with the proof that no wildcard does (RFC 4035 §5.3.4 and §5.4, RFC 5155 §8.4, §8.7 and §8.8)
- Validate every record set of the answer and authority sections. The response has the result of its answer, the lowest of the record sets that answer the question. Every other record set that it carries must be authentic beside a Secure answer, and none of them may fail validation, or the response is refused as Bogus (RFC 4035 §3.2.3)
- Accept as the answer only the records that answer the question: those of the queried name and type, or the CNAME chain that leads to them, with a response code that fits. For a DS query, the CNAME record of the queried name is the answer too if the response holds nothing else: a name that has a CNAME record has no other data, so it is no delegation (RFC 1034 §3.6.2). A response that goes on to the target of the CNAME must hold the DS records of the target or the proof that it has none
- Leave an NS record set without signature in the authority section, which some forwarders add to their answers, out of the validation instead of failing the response for it, and remove it from a response that gets the AD flag
- Return the answer to a query for RRSIG records without validating it, and without the AD flag: nothing signs these records
- Pass on a reply with which the upstream reports a failure (SERVFAIL, REFUSED or any other RCODE than NOERROR, NXDOMAIN and YXDOMAIN) without validating it, with its RCODE and its extended DNS errors: it is no answer, and no validation failure
- Return SERVFAIL for responses that fail validation (Bogus): those with invalid DNSSEC signatures and, for a name below a trust anchor, those whose validation cannot be completed, for example because a DNSKEY or DS lookup fails (RFC 4035 §5.5). Before that, the upstream is asked for the response once more (see [Validation Results](#validation-results))
- Return the data without validating it, and without the AD flag, to a client that set the Checking Disabled (CD) bit, since that client validates itself (RFC 4035 §3.2.2)
- Set the Authenticated Data (AD) flag only after successful validation
- Remove the records of the additional section, except the EDNS OPT record, from a response that gets the AD flag: nothing validates them, and the flag does not cover them (RFC 4035 §3.2.3)
- Send no record set of a response that gets the AD flag with a longer TTL than its signature allows: the TTL that the zone signed, and no longer than the time until the signature expires (RFC 4035 §5.3.3). Blocky's own cache holds the response for no longer than that either, whatever `caching.minTime` is (see [Caching](#caching)), and a cached response is validated again every time it is served
- Add the Extended DNS Error (EDE) code per RFC 8914 that says why validation failed (see [Validation Results](#validation-results))

Independently of this setting, Blocky normalizes every response against the DNSSEC-related bits of the query it answers, because the client's DO bit is not necessarily the one used towards the upstream:

- The DNSSEC records (RRSIG, DNSKEY, DS, NSEC, NSEC3) are stripped from the response of a client that did not set the DO bit, unless that client explicitly queried for one of those types or sent an ANY query (RFC 4035 §3.2.1, RFC 3225 §3). Validation is unaffected: the DO bit is still set towards the upstream
- The DO bit of the query is copied into the response (RFC 3225 §3)
- The AD flag is only reported to clients that asked for the validation result by setting the DO or AD bit (RFC 6840 §5.8)

### RFC Compliance

Blocky's DNSSEC implementation complies with the following RFCs:

- **RFC 4033/4034/4035** (DNSSEC core specifications): Fully implemented
- **RFC 5155** (NSEC3): Implemented with configurable iteration limits
- **RFC 6840** (DNSSEC clarifications): Implemented including algorithm downgrade protection
- **RFC 8624** (Algorithm implementation requirements): Supports recommended algorithms
- **RFC 8914** (Extended DNS Errors): Provides detailed error information

### Security Benefits

DNSSEC validation protects against:

- **Cache poisoning attacks**: Prevents attackers from injecting false DNS records into the cache
- **Man-in-the-middle attacks**: Ensures DNS responses haven't been tampered with in transit
- **DNS spoofing**: Verifies that DNS responses come from authoritative sources
- **Forged denial-of-existence**: Validates that NXDOMAIN responses are authentic

### Configuration Parameters

| Parameter                 | Type          | Mandatory | Default value | Description                                                                                       |
| ------------------------- | ------------- | --------- | ------------- | ------------------------------------------------------------------------------------------------- |
| dnssec.validate           | bool          | no        | false         | Enable DNSSEC validation                                                                          |
| dnssec.maxChainDepth      | uint          | no        | 10            | Maximum number of zones in a chain of trust below its trust anchor (DoS protection)               |
| dnssec.cacheExpirationHours | uint        | no        | 1             | How long to cache validation results at most, in hours. What validation found about a zone is dropped earlier, when the TTL or the signature of the records that proved it ends |
| dnssec.maxUpstreamQueries | uint          | no        | 30            | Maximum upstream DNS queries (DNSKEY/DS lookups) that the validation for one client query makes (DoS protection) |
| dnssec.maxNSEC3Iterations | uint          | no        | 150           | Maximum NSEC3 hash iterations allowed (DoS protection, per RFC 5155 §10.3)                        |
| dnssec.clockSkewToleranceSec | uint       | no        | 3600          | Clock skew tolerance in seconds for signature validation (per RFC 6781 §4.1.2)                    |
| dnssec.trustAnchors       | string array  | no        | []            | Custom trust anchors (DNSKEY or DS records). Empty array uses built-in root trust anchors         |

### DoS Protection

DNSSEC validation can be computationally expensive and requires additional DNS queries. Blocky includes several protections against DoS attacks:

- **maxChainDepth**: Limits the chain of delegated zones that validation follows below a trust anchor. Labels that are no zone of their own, like those of `a.b.c.d.e.f.g.h.i.j.example.com` inside the zone `example.com`, are not counted: `maxUpstreamQueries` bounds the lookups for them
- **maxUpstreamQueries**: Limits the number of upstream queries (DNSKEY/DS lookups) that the validation for one client query makes, to prevent query amplification. A response that is asked for a second time (see [Validation Results](#validation-results)) is validated with the queries that the first validation left
- **maxNSEC3Iterations**: Limits NSEC3 hash iterations to prevent CPU exhaustion attacks
- **Work per client query**: Makes at most 8 tries, each of one signature with one key, to verify one record set, and for one client query verifies at most 128 signatures and computes at most 128 NSEC3 hashes. The DNSKEY and DS lookups made for the response count towards these limits, and so does the validation of a response that is asked for a second time. The limits are not configurable. A response that needs more is Bogus, and what its validation finds after it ran out is not cached
- **Validation caching**: Caches validation results to avoid repeated expensive validations

### Clock Skew Tolerance

DNSSEC signatures have inception and expiration timestamps. Blocky validates that the current time falls within this validity window. However, in real-world deployments, system clocks may not be perfectly synchronized, which can cause valid signatures to be rejected.

The `clockSkewToleranceSec` parameter (default: 3600 seconds = 1 hour) allows validation to succeed even if the system clock is off by the specified amount. This matches the behavior of industry-standard validators like Unbound and BIND.

**Common scenarios where clock skew tolerance is important:**

- **Virtual machines**: Clock drift after suspend/resume or snapshot restore operations
- **Containers**: Clock synchronization issues with the host system
- **IoT/embedded devices**: Systems without NTP or with battery-backed RTCs that lose time
- **Systems during NTP sync**: Time adjustment in progress when DNSSEC validation is needed
- **Raspberry Pi and similar SBCs**: Devices that lose time on power loss

**Recommended values:**

- **300 seconds (5 minutes)**: Conservative setting, handles typical NTP drift
- **3600 seconds (1 hour)**: Default, handles timezone/DST issues and matches Unbound/BIND
- **7200 seconds (2 hours)**: Lenient setting for systems with significant clock problems

!!! warning "Security vs. Robustness Tradeoff"
    Larger clock skew tolerance values increase the risk of accepting signatures that are actually expired or not yet valid. Smaller values increase the risk of false negatives from clock drift. For production deployments, ensure NTP or systemd-timesyncd is properly configured and use the default 1-hour tolerance.

### Validation Results

Blocky classifies DNSSEC validation results into four categories:

| Result          | Description                                                          | Response Handling                        |
| --------------- | -------------------------------------------------------------------- | ---------------------------------------- |
| **Secure**      | Valid DNSSEC signatures and complete chain of trust for every part of the response | AD flag set, response returned           |
| **Insecure**    | The domain, or a part of the answer such as the target of a CNAME, is in a zone that its parent zone proves to be unsigned, or that has DS records, none with both a key algorithm and a digest type that blocky supports (see [Supported Algorithms](#supported-algorithms)), or is a name that does not exist in a range that NSEC3 Opt-Out leaves open for unsigned delegations (RFC 5155 §9.2) | AD flag cleared, response returned       |
| **Bogus**       | Invalid DNSSEC signatures or broken chain of trust, missing signatures or proofs in a signed zone, records that do not answer the question, a validation that needs more work than its limits allow (see [DoS Protection](#dos-protection)), or, for a name below a trust anchor, a validation that cannot be completed because a DNSKEY or DS lookup fails (RFC 4035 §5.5) | SERVFAIL returned with the EDE code that says why (see below), response type `BOGUS` |
| **Indeterminate** | No trust anchor is above the name, so nothing says whether its zone is signed (RFC 4033 §5). This needs custom trust anchors without one for the root: no lookup is made for such a name | AD flag cleared, response returned |

Many validation failures are transient (RFC 4035 §4.7): a response that fails validation says that the response is
bad, not that the name is. A resolver may leave out a part of what a zone sent in one response and send it whole in
the next, and a query whose response lacks NSEC records of the proof that a name or type does not exist must be sent
again (RFC 4035 §5.4). So before Blocky answers SERVFAIL, it asks the upstream for the response once more, not its
own cache, which holds the one that failed, and validates the second response. What that validation finds is what
the client gets:

- Both validations together stay within the limits of one (see [DoS Protection](#dos-protection)), and a response
  whose validation ran out of one of them is not asked for again.
- A response is not asked for again either when a DNSKEY or DS lookup of its validation ended without a reply or
  with a reply that reports a failure, such as SERVFAIL or REFUSED, whatever else is wrong with the response:
  asking again would make that lookup again and wait for it again. The upstream made its own tries for it (RFC 9520
  §3.1), and the client gets its SERVFAIL after one wait for them.
- The cache holds the second response in the place of the first, if it is one that can be cached.
- A query that fails validation twice, because its second response failed too or did not come, or once because a
  lookup got no reply (or one that reports a failure), is answered SERVFAIL for the next second, with the EDE code
  of that failure, without further upstream queries and without validating again (RFC 4035 §4.7, RFC 9520 §3.2
  and §3.4). Each time it fails so again within a minute after that, with no response that validated in between,
  the time doubles, up to a minute: a failure that passes costs a second, and one that stays is asked once a
  minute. The two times are not configurable. Blocky keeps up to 1000 such queries, each for the upstream group of
  its client and in the form in which it was sent: a query for the same name and type with other flags, another
  class or other EDNS data is asked as usual, and so is one of a client that sets the CD bit. A validation that ran
  out of its limits (see [DoS Protection](#dos-protection)) is not kept. Other names of a zone that fails
  validation cost two upstream queries and two validations each.
- With [DNS64](#dns64), the AAAA response and the A response that AAAA records are synthesized from are validated
  one after the other, each as a response of its own, with a second ask and limits of its own (see
  [DoS Protection](#dos-protection)). When one of the two fails validation, the client gets its SERVFAIL, and
  nothing is synthesized. Neither response is validated for a client that sets the CD bit: unless it sets the DO
  bit too, synthesis goes on with the two responses as they are.

Validation needs an upstream resolver that passes on every DNSSEC record of an answer. When a resolver leaves a part
of a proof out of both responses, the query is answered SERVFAIL although the zone is signed correctly, and nothing
that Blocky could ask differently changes that.

A DNSKEY or DS lookup fails when it gets no reply, or a reply that does not answer it: a truncated one, one without the
DNSKEY records of the zone, or, for DS records, one with neither the records nor NSEC/NSEC3 records that deny them. A
reply that reports a failure, with SERVFAIL, REFUSED or any other code than NOERROR, NXDOMAIN and YXDOMAIN, counts as no
reply: with it the upstream says that it failed, after its own tries. Blocky asks once more for a reply that came and
did not answer, within `maxUpstreamQueries`. A lookup whose two tries both got such a reply is followed by the second
ask for the response, as any validation failure is; a lookup whose first or second try got no reply is not. Blocky
caches nothing of a zone for a lookup that failed: only the query that needed it gets SERVFAIL, and the next query,
after the refusal described above, validates again. Records that came and do not verify are different: when the last
validation for a query finds them so, their zone is Bogus for a minute. The EDE code of the SERVFAIL tells the reason,
for the response that was validated last:

| EDE code                           | Reason                                                                                         |
| ---------------------------------- | ---------------------------------------------------------------------------------------------- |
| `22 (No Reachable Authority)`      | A DNSKEY or DS lookup got no reply from the upstream (an error or a timeout), or one that reports a failure, such as SERVFAIL or REFUSED |
| `23 (Network Error)`               | The reply to a DNSKEY or DS lookup came truncated, or the reply to a DS lookup had the code YXDOMAIN |
| `9 (DNSKEY Missing)`               | The reply to a DNSKEY lookup had the code YXDOMAIN, or did not hold the DNSKEY records of the zone |
| `12 (NSEC Missing)`                | The reply to a DS lookup held neither the DS records nor NSEC/NSEC3 records that deny them     |
| `10 (RRSIGs Missing)`              | A record set of a signed zone came without signature                                           |
| `7 (Signature Expired)`            | Every signature of a record set verifies, and has expired                                      |
| `8 (Signature Not Yet Valid)`      | Every signature of a record set verifies, and is not yet valid                                 |
| `1 (Unsupported DNSKEY Algorithm)` | Every signature of a record set is of an algorithm, or names a key, that blocky cannot verify with |
| `6 (DNSSEC Bogus)`                 | Any other failure, also a record set whose signatures fail for different reasons               |

A `BOGUS` result means blocky could not obtain a trustworthy answer, so it counts as an **error**
in the [statistics](#statistics) — not as a block. A domain whose operator has misconfigured DNSSEC
is not something blocky blocked, and never appears in `topBlockedDomains`.

!!! note "Upgrading"

    Validation failures previously used the `BLOCKED` response type, which counted them as blocks
    and reported them to clients as Extended DNS Error `15 (Blocked)` instead of `6 (DNSSEC
    Bogus)`. Query log rows written before the upgrade keep the old value, so a dashboard grouping
    by response type shows `BLOCKED` and `BOGUS` side by side for the retention period.

### Trust Anchors

By default, Blocky uses the latest IANA root trust anchors (KSK-2017 and KSK-2024) for DNSSEC validation. These are the same trust anchors used by major DNS resolvers and are embedded in the Blocky binary.

#### Custom Trust Anchors

You can override the default trust anchors for:

- Testing DNSSEC in lab environments
- Validating private/internal DNSSEC-signed zones
- Using specific trust anchors for organizational requirements

Trust anchors can be specified in two formats:

1. **DNSKEY format**: Full DNSKEY record in zone file format
2. **DS format**: DS record pointing to a DNSKEY in the child zone

!!! warning
    Specifying custom trust anchors **replaces** the default root trust anchors. If you need to validate both public domains and private zones, you must include both the root trust anchors and your custom anchors.

With a trust anchor for a zone and another for a zone below it, the closest one decides: the data of the lower zone and the zones below it is validated through the lower trust anchor alone, and neither signatures nor proofs of non-existence from a zone above it are accepted for that data. RFC 6840 §5.10 leaves this choice to the validator and suggests accepting any trust anchor that succeeds; Blocky follows the "closest encloser" policy of its Appendix C.1, as Unbound does. Two consequences:

- A lower trust anchor that is out of date makes its zone fail validation, even where the chain of trust from the root would validate it.
- Trust anchors apply to every client group. If some clients are sent to upstreams that serve the public records of a name that has a trust anchor for a private zone (split horizon), those records fail validation for them.

### Supported Algorithms

Blocky supports the following DNSSEC algorithms per RFC 8624:

| Algorithm | ID | Status | Security Level |
| --------- | -- | ------ | -------------- |
| RSASHA1   | 5  | Deprecated (still supported) | Weak |
| RSASHA1-NSEC3-SHA1 | 7 | Deprecated (still supported) | Weak |
| RSASHA256 | 8  | Recommended | Moderate |
| RSASHA512 | 10 | Recommended | Moderate |
| ECDSAP256SHA256 | 13 | Recommended | Strong |
| ECDSAP384SHA384 | 14 | Recommended | Strong |
| ED25519   | 15 | Recommended | Very Strong |

Blocky verifies no signature of another algorithm, ED448 (16) among them. It uses a DS record only if it supports both the key algorithm and the digest type of that record: SHA-1 (1), SHA-256 (2) or SHA-384 (4). A zone that has DS records of which blocky uses none is treated as Insecure, like an unsigned zone (RFC 4035 §5.2, RFC 6840 §5.2). In a zone that has a DS record that blocky uses, a signature of another algorithm is left out: a record set is validated with its other signatures, and fails validation if it has none (RFC 6840 §5.11).

RSASHA256 and RSASHA512 keys are used with public exponents up to 2^32+1, RSASHA1 and RSASHA1-NSEC3-SHA1 keys with exponents up to 2^31-1. A signature made with a larger exponent does not verify, and a zone whose DS records name only keys with larger exponents, all of them in its DNSKEY record set, is treated as Insecure.

Blocky automatically selects the strongest available algorithm when multiple signatures are present, providing protection against algorithm downgrade attacks per RFC 6840 §5.11.

### Performance Considerations

DNSSEC validation adds overhead to DNS resolution:

- **Additional queries**: Each validation may require 2-4 additional queries for DNSKEY and DS records
- **Cryptographic operations**: Signature verification requires CPU time
- **Caching helps significantly**: The validation cache reduces overhead for frequently queried domains

Recommendations:

- Start with `cacheExpirationHours: 1` and increase if validation overhead is acceptable
- Monitor upstream query count with the `maxUpstreamQueries` metric
- Use `prefetching` in the caching resolver to keep the responses of popular domains in the cache; a prefetched response is validated when it is served, not before
- Consider disabling for high-volume recursive resolvers if performance is critical

### Examples

!!! example "Basic DNSSEC validation"

    ```yaml
    dnssec:
      validate: true
    ```

    This enables DNSSEC validation with all default settings. Blocky will validate all DNSSEC-signed domains using the built-in root trust anchors.

!!! example "DNSSEC validation with custom DoS protection"

    ```yaml
    dnssec:
      validate: true
      maxChainDepth: 15
      maxUpstreamQueries: 50
      maxNSEC3Iterations: 100
      cacheExpirationHours: 2
    ```

    This configuration increases the allowed chain depth and upstream queries for complex delegation scenarios, while reducing NSEC3 iterations for better DoS protection and doubling the cache duration.

!!! example "DNSSEC validation with clock skew tolerance for embedded systems"

    ```yaml
    dnssec:
      validate: true
      clockSkewToleranceSec: 7200  # 2 hours tolerance for systems with clock drift
    ```

    This configuration is suitable for embedded devices, Raspberry Pi, or systems without reliable NTP. The 2-hour tolerance allows validation to succeed even with significant clock drift, while still providing DNSSEC security.

!!! example "DNSSEC validation with custom trust anchor for private zone"

    ```yaml
    dnssec:
      validate: true
      trustAnchors:
        # Root KSK-2024 (required for public domains)
        - ". 172800 IN DNSKEY 257 3 8 AwEAAaz/tAm8yTn4Mfeh5eyI96WSVexTBAvkMgJzkKTOiW1vkIbzxeF3..."
        # Custom DNSKEY for internal zone
        - "corp.internal. 86400 IN DNSKEY 257 3 13 mdsswUyr3DPW132mOi8V9xESWE8jTo0dxCjjnopKl+GqJxpVXckHAeF..."
    ```

    This configuration validates both public internet domains (using the root trust anchor) and a private `corp.internal` zone using a custom trust anchor.

!!! example "Testing DNSSEC validation"

    ```yaml
    dnssec:
      validate: true
    log:
      level: debug
    ```

    Enable debug logging to see detailed DNSSEC validation information for troubleshooting.

### Monitoring

Blocky exposes Prometheus metrics for DNSSEC validation:

- `blocky_dnssec_validation_total{result="secure|insecure|bogus|indeterminate"}`: Total validations by result
- `blocky_dnssec_cache_hits_total`: Number of validation cache hits
- `blocky_dnssec_validation_duration_seconds{result="..."}`: Validation duration histogram

### Troubleshooting

**Problem**: All DNSSEC-signed domains return SERVFAIL

- Check that your upstream DNS servers support DNSSEC and return DNSSEC records
- Verify the DO bit is being set on upstream queries (check logs with `log.level: debug`)
- Ensure your upstream servers are not stripping DNSSEC records

**Problem**: Specific domain fails DNSSEC validation

- Check if the domain's DNSSEC is properly configured using online validators like [DNSViz](https://dnsviz.net/) or [Verisign DNSSEC Debugger](https://dnssec-debugger.verisignlabs.com/)
- Enable debug logging to see detailed validation failure reasons
- Check for expired RRSIG records or missing DNSKEY records

**Problem**: High CPU usage after enabling DNSSEC

- Increase `cacheExpirationHours` to reduce validation frequency
- Lower `maxNSEC3Iterations` if validating many NSEC3-signed zones
- Consider disabling DNSSEC validation for internal-only resolvers

**Problem**: Validation fails with "budget exhausted"

- Increase `maxUpstreamQueries` for domains with complex delegation chains
- Check if upstream servers are slow to respond (may require multiple retries)
- Increase `maxChainDepth` for names below a long chain of delegated zones

**Problem**: Signatures rejected as "expired" or "not yet valid" despite being valid

- Check your system clock is synchronized with NTP (`timedatectl status` on Linux)
- Increase `clockSkewToleranceSec` if your system has known clock drift issues (VMs, containers, embedded devices)
- Verify RRSIG inception/expiration times are reasonable using online validators
- For systems without NTP, consider using a larger tolerance (e.g., 7200 seconds = 2 hours)

## DNS64

DNS64 (RFC 6147) enables IPv6-only clients to access IPv4-only services by synthesizing AAAA (IPv6) records from A (IPv4) records. This technology is critical for IPv6-only networks such as cellular networks, IoT deployments, modern datacenters, and enterprise networks transitioning to IPv6.

### Overview

When DNS64 is enabled, Blocky will:

- Intercept AAAA queries and check if native IPv6 records exist
- If no native AAAA records are found, query for A records, with the client's own query: its flags and its EDNS
  options, such as an [ECS option](#edns-client-subnet-options), go to the upstream as they do with the AAAA query
- Synthesize AAAA records by embedding IPv4 addresses into configured IPv6 prefixes
- Return synthesized AAAA records with proper TTL and DNSSEC handling
- Preserve CNAME/DNAME chains in synthesized responses
- Skip synthesis if AAAA records already exist (unless they're in the exclusion set)

!!! warning "NAT64 Required"
    DNS64 **requires** a NAT64 gateway in your network. DNS64 alone won't enable IPv6-only clients to reach IPv4 destinations.
    The DNS64 prefix must match your NAT64 gateway's configuration.

### RFC Compliance

Blocky's DNS64 implementation complies with:

- **RFC 6147** (DNS64 specification): Non-validating mode, and validating resolver mode (Section 5.5) when [DNSSEC validation](#dnssec-validation) is enabled, except that the AD bit is never set on a synthesized response
- **RFC 6052** (IPv4-to-IPv6 address embedding): All six prefix lengths supported (/32, /40, /48, /56, /64, /96)
- **RFC 8914** (Extended DNS Errors): Synthesized responses include EDE code 4 (Forged Answer)

### Configuration Parameters

| Parameter          | Type           | Mandatory | Default value                                        | Description                                                                                           |
| ------------------ | -------------- | --------- | ---------------------------------------------------- | ----------------------------------------------------------------------------------------------------- |
| dns64.enable       | bool           | no        | false                                                | Enable DNS64 synthesis                                                                                |
| dns64.prefixes     | array of CIDR  | no        | [64:ff9b::/96]                                       | IPv6 prefixes for synthesis. Valid lengths: /32, /40, /48, /56, /64, /96 (per RFC 6052)              |
| dns64.exclusionSet | array of CIDR  | no        | [::ffff:0:0/96, ::1/128, fe80::/10] + prefixes      | Custom exclusion set. Advanced use only - overrides default exclusion behavior              |

### DNS64 Prefixes

DNS64 uses IPv6 prefixes to embed IPv4 addresses. RFC 6052 defines six valid prefix lengths, each with different bit layouts:

| Prefix Length | Bits Used | IPv4 Position | Example Prefix     | Example Synthesis                              |
| ------------- | --------- | ------------- | ------------------ | ---------------------------------------------- |
| /96           | 96        | bits 96-127   | `64:ff9b::/96`     | `192.0.2.1` → `64:ff9b::192.0.2.1`             |
| /64           | 64        | bits 72-103   | `2001:db8::/64`    | `192.0.2.1` → `2001:db8::c000:201`             |
| /56           | 56        | bits 56-63, 72-95 | `2001:db8::/56` | `192.0.2.1` → `2001:db8:c0:0:201::`            |
| /48           | 48        | bits 48-63, 72-87 | `2001:db8::/48` | `192.0.2.1` → `2001:db8:0:c000:2:100::`        |
| /40           | 40        | bits 40-63, 72-79 | `2001:db8::/40` | `192.0.2.1` → `2001:db8:c0:2:1::`              |
| /32           | 32        | bits 32-63    | `2001:db8::/32`    | `192.0.2.1` → `2001:db8:c000:201::`            |

**Well-known prefix (default)**: `64:ff9b::/96` is the RFC 6052 well-known prefix, recommended for most deployments.

**Multiple prefixes**: You can configure multiple prefixes for load balancing across multiple NAT64 gateways. DNS64 will synthesize one AAAA record per prefix per A record.

!!! warning "Prefix Overlap Validation"
    Blocky validates that configured prefixes do not overlap. Overlapping prefixes will cause startup failure.

### Exclusion Set

DNS64 will **not** synthesize AAAA records if the response already contains AAAA records that are **not** in the exclusion set. This prevents synthesizing for domains that already have native IPv6 support.

#### Default Exclusion Set (Recommended)

If `dns64.exclusionSet` is not configured, Blocky uses the default exclusion set:

- **IPv4-mapped IPv6 addresses** (`::ffff:0:0/96`) - RFC 6147 requirement
- **Loopback address** (`::1/128`) - RFC 6147 recommendation
- **Link-local addresses** (`fe80::/10`) - RFC 6147 recommendation
- **Unspecified address** (`::/128`) - Special case
- **Configured DNS64 prefixes** - Automatically added to prevent synthesis loops

**Example**: If a domain returns AAAA record `2001:db8::1` (not in exclusion set), DNS64 will **not** synthesize. If a domain returns only `::1` (in exclusion set), DNS64 **will** synthesize from A records.

#### Custom Exclusion Set (Advanced)

!!! warning "Advanced Configuration"
    Configuring a custom exclusion set is an **advanced feature** and should only be used if you understand DNS64 synthesis behavior. Most users should use the default exclusion set.

You can configure a custom exclusion set using the `dns64.exclusionSet` parameter:

!!! example
    ```yaml
    dns64:
      enable: true
      prefixes:
        - 64:ff9b::/96
      exclusionSet:
        - ::ffff:0:0/96  # IPv4-mapped (REQUIRED by RFC)
        - ::1/128        # Loopback (recommended)
        - fe80::/10      # Link-local (recommended)
        - 64:ff9b::/96   # Your configured prefix (recommended to prevent loops)
        - 2001:db8::/32  # Custom exclusion range
    ```

!!! danger "Important: No Automatic Prefix Addition"
    When using a custom exclusion set, **configured DNS64 prefixes are NOT automatically added**. You must explicitly include your configured prefixes in the exclusion set to prevent synthesis loops.

    **Bad configuration** (will cause synthesis loops):
    ```yaml
    dns64:
      prefixes:
        - 64:ff9b::/96
      exclusionSet:
        - ::ffff:0:0/96  # Missing configured prefix!
    ```

    **Good configuration**:
    ```yaml
    dns64:
      prefixes:
        - 64:ff9b::/96
      exclusionSet:
        - ::ffff:0:0/96
        - 64:ff9b::/96   # Includes configured prefix
    ```

### Lookups that fail

DNS64 asks for the AAAA records and, if there are none, for the A records:

- **The AAAA lookup**: NXDOMAIN is returned. Any other RCODE but SERVFAIL counts as an empty answer and leads to the A lookup (RFC 6147 Section 5.1.2). SERVFAIL ends the query, and so does a lookup without a reply, which counts as SERVFAIL (Section 5.1.3). Section 5.1.2 would go on to the A lookup after these too. Blocky does not: a SERVFAIL may be a failure of validation, at Blocky or at the upstream, which Section 5.5 answers with SERVFAIL
- **The A lookup**: a reply with any RCODE but NOERROR is returned for the AAAA question (Section 5.1.6), one above 15 as SERVFAIL. A lookup without a reply ends the query in SERVFAIL (Sections 5.1.3 and 5.1.6)

### DNSSEC Handling

DNS64 handles DNSSEC as follows:

- **Validation**: With [DNSSEC validation](#dnssec-validation) enabled, the AAAA response and the A response are validated before synthesis, as any other response is (RFC 6147 Section 5.5); if either fails, SERVFAIL is returned and nothing is synthesized. Neither is validated for a client that sets the CD bit: unless it sets the DO bit too, synthesis goes on with the two responses as they are
- **DO bit**: Copied from original AAAA query to A query (preserves client's DNSSEC request)
- **CD bit**: Copied from original AAAA query to A query (preserves checking-disabled flag)
- **DO and CD bits both set**: No synthesis, for a client that validates and synthesizes itself (RFC 6147 Section 5.5)
- **AD bit**: Always **cleared** in synthesized responses (synthesis breaks authentication)
- **Extended DNS Error**: Synthesized responses include EDE code 4 (Forged Answer)

!!! info "Future: AD Bit for Synthesized Responses"
    Future enhancement may set the AD bit for synthesized responses whose AAAA and A responses both validated (RFC 6147 Section 5.5).

### Performance Considerations

DNS64 adds overhead to DNS resolution:

- **Additional A query**: Every AAAA query that requires synthesis triggers an additional A query
- **Caching is critical**: Enable caching to minimize upstream query load
- **Cache hit rate**: With caching, a repeated query gets its AAAA and A responses from the cache; the synthesis itself is done for every query. The exceptions are a query with the CD bit set, whose responses the cache does not store, and one with RD clear, which does not use the cache

!!! warning "Enable Caching for DNS64"
    DNS64 without caching will **double** upstream query load (one AAAA + one A per query). Blocky will log a warning if DNS64 is enabled without caching.

## Queries that Blocky refuses

A query that Blocky does not serve is refused, on every listener, with the RCODE that says why:

- NOTIMP for a NOTIFY, which Blocky does not implement
  ([RFC 1996 §3.12](https://www.rfc-editor.org/rfc/rfc1996#section-3.12))
- FORMERR for a query without a question
- FORMERR for a query with more than one OPT record
  ([RFC 6891 §6.1.1](https://www.rfc-editor.org/rfc/rfc6891#section-6.1.1))
- BADVERS, with an OPT record of version 0, for a query in another EDNS version than 0
  ([RFC 6891 §6.1.3](https://www.rfc-editor.org/rfc/rfc6891#section-6.1.3))
- FORMERR for a query with more than one [ECS option](#edns-client-subnet-options): the order of options has no
  meaning, so none of them is the subnet that the query is for
  ([RFC 6891 §6.1.2](https://www.rfc-editor.org/rfc/rfc6891#section-6.1.2),
  [§7](https://www.rfc-editor.org/rfc/rfc6891#section-7))
- REFUSED for a query with an [ECS option that is not used](#edns-client-subnet-options)
  ([RFC 7871 §7.5](https://www.rfc-editor.org/rfc/rfc7871#section-7.5)), if none of the above holds: the reply has
  that option with a scope of 0

Such a query is not resolved: no upstream is asked for its name, whatever it asks for, and it is refused before
`filtering`, `fqdnOnly` or the [health check name](#healthcheck) reply to it. It takes a token of the
[rate limit](#rate-limiting-per-client-ip) and is in the [statistics](#statistics) as `REJECTED`, or as `ECSREFUSED`
for an ECS option that is not used. It is refused below
the [client name lookup](#client-name-lookup), so that the statistics have it under the name of its client: with
`clientLookup.upstream` set, it waits for the reverse lookup of its address whenever Blocky does not hold that name,
unless the rate limit drops it. Its reply has the question of the query, where it has one, and Blocky's own OPT record
for a query with one. It is given above the query log and the metrics, like that of `filtering` and `fqdnOnly`, and
has no [extended DNS error](#deliver-ede-codes-as-edns0-option), also with `ede.enable`.

A message that is refused from its header, or that cannot be read, gets its reply, if any, before all of that, with or
without a question: one whose header announces more than one question, more than one answer or authority record or
more than two additional records, or one with another opcode than QUERY and NOTIFY. It takes no token of the rate
limit and is not in the statistics.

## Healthcheck

Blocky responds to a dedicated `healthcheck.blocky` DNS query that is
designed for container liveness probes. It is answered on every
listener (UDP, TCP, DoT, DoH) and for any query type with `NOERROR` and
an empty answer section. No upstream is asked for it, and it is not in
the query log or the metrics. A query for it that Blocky
[refuses](#queries-that-blocky-refuses), such as one in EDNS version 1,
is refused like any other.

Without a [rate limit](#rate-limiting-per-client-ip), which is the
default, the name is answered at the head of the resolver chain, before
anything else, for every address: it is not in the statistics and waits
for no lookup, so it stays cheap and is unaffected by upstream health.

With the rate limit enabled, that holds for a probe alone: a query to a
DNS listener (UDP, TCP or DoT) from a loopback address, which is one
from this host, or from an address in the limit's `allowlist`. It takes
no token and is never dropped. `blocky healthcheck` and the
`HEALTHCHECK` of the container image ask a DNS listener from a loopback
address, unless `ports.dns` names an address that is not one.

That is for a reason of security. The limiter keeps a bounded number of
buckets, and a flood from source addresses that are not real can fill
them; every address that is new is dropped then. Were the probe dropped
too, such a flood would make a Blocky that serves fail its own liveness
probe and be restarted.

Every other query for the name is then a query like any other for the
limit and the statistics: unless its address is in `allowlist`, it
takes a token and is dropped when the bucket of its address is empty,
or when the store is full and holds no bucket for it. A reply to every
address above the limiter would be a reply without a limit, and over
UDP the source address of a query can be forged. A reply over UDP is no
larger than the query, so nothing is amplified. Over HTTP (DoH and
`/api/query`) the name is never a probe's then, because a reverse proxy
on this host asks from a loopback address for callers that are not this
host.

Like every query, it is then answered below the
[client name lookup](#client-name-lookup), so that the statistics have
it under the name of its client: with `clientLookup.upstream` set, it
waits for the reverse lookup of its address whenever Blocky does not
hold that name, and a probe can fail while that upstream does not
answer. With a rate limit, a probe therefore asks a DNS listener, and
one on another host, or one that asks another address of this host than
a loopback one, belongs in `rateLimit.allowlist`.

!!! example

    ```sh
    dig @<blocky-host> -p <dns-port> healthcheck.blocky A +short
    ```

    Returns no answer records but `status: NOERROR` — probes should
    test for `status: NOERROR`, not for any record content.

!!! tip "Docker / Kubernetes liveness probe"

    A liveness probe should treat a `NOERROR` response as healthy.
    Example for Docker Compose:

    ```yaml
    healthcheck:
      test: ["CMD", "dig", "@127.0.0.1", "-p", "53", "healthcheck.blocky", "+short", "+tries=1"]
      interval: 30s
      timeout: 5s
      retries: 3
    ```

## SSL certificate configuration (DoH / TLS listener)

See [Wiki - Configuration of HTTPS](https://github.com/0xERR0R/blocky/wiki/Configuration-of-HTTPS-for-DoH-and-Rest-API)
for detailed information, how to create and configure SSL certificates.

DoH url: `https://host:port/dns-query`

### JSON over DoH

The DoH endpoint (by default `/dns-query`) also supports `application/dns-json`.
Supply a `name` and optionally a `type` (a record type mnemonic such as `AAAA` or its numeric code, such as `28`).
Omitting `type` selects `A`.

For **GET**, explicitly request JSON with `Accept: application/dns-json`.
Without that header, a request with only `?name=example.com` returns HTTP 400 because binary DoH requires
the `dns` parameter.

```sh
curl -H 'Accept: application/dns-json' 'https://host:port/dns-query?name=example.com'
```

When listing multiple formats, give JSON a higher quality than `application/dns-message`.
The most specific matching media range sets the binary preference. For example,
`Accept: application/dns-json;q=0.5, */*;q=1` selects binary DNS. Binary DNS also wins ties.

For **POST**, set `Content-Type: application/dns-json` and send one UTF-8 JSON object of at most 512 bytes.
The request's `Content-Type` selects the response format, so `Accept` is optional.

```sh
curl -H 'Content-Type: application/dns-json' -d '{"name":"example.com","type":"AAAA"}' 'https://host:port/dns-query'
```

The JSON response includes the DNS response code in `Status`, the `TC`, `RD`, `RA`, `AD` and `CD` flags,
and the `Question` and `Answer` arrays. It omits the Authority and Additional sections.
DNS errors such as SERVFAIL still return HTTP 200. Check `Status` for the DNS result.

Each answer's `data` contains only the record's RDATA. For NULL and unknown record types, Blocky uses
RFC 3597 notation with the byte count and hexadecimal payload. For example, the bytes `ff 00 80` appear
as `"data":"\\# 3 ff0080"` in JSON. An empty payload appears as `"data":"\\# 0"`.

JSON queries ignore the unsupported **DNSSEC** parameters `do` and `cd` and set neither AD nor DO.
Blocky therefore reports `AD: false` even for a validated answer. `CD: false` means the client did not
disable checking. Neither flag tells you whether [DNSSEC validation](#dnssec-validation) ran.
Use binary DoH to control these flags.

## Sources

Sources are a concept shared by the blocking and hosts file resolvers. They represent where to load the files for each resolver.

The supported source types are:

- HTTP(S) URL (any source starting with `http`)
- inline configuration (any source containing a newline)
- local file path (any source not matching the above rules)

!!! note

    The format/content of the sources depends on the context: lists and hosts files have different, but overlapping, supported formats.

!!! example

    ```yaml
    - https://example.com/a/source # blocky will download and parse the file
    - /a/file/path # blocky will read the local file
    - | # blocky will parse the content of this multi-line string
      # inline configuration
    ```

### Sources Loading

This sections covers `loading` configuration that applies to both the blocking and hosts file resolvers.
These settings apply only to the resolver under which they are nested.

!!! example

    ```yaml
    blocking:
      loading:
        # only applies to allow/denylists

    hostsFile:
      loading:
        # only applies to hostsFile sources
    ```

#### Refresh / Reload

To keep source contents up-to-date, blocky can periodically refresh and reparse them. Default period is
**4 hours**. You can configure this by setting the `refreshPeriod` parameter to a value in **duration format**.
A value of zero or less will disable this feature.

!!! example

    ```yaml
    loading:
      refreshPeriod: 1h
    ```

    Refresh every hour.

### Downloads

Configures how HTTP(S) sources are downloaded:

| Parameter    | Type     | Mandatory | Default value | Description                                    |
| ------------ | -------- | --------- | ------------- | ---------------------------------------------- |
| timeout      | duration | no        | 5s            | Download attempt timeout                       |
| writeTimeout | duration | no        | 20s           | File write attempt timeout                     |
| readTimeout  | duration | no        | 20s           | Download request read timeout                  |
| readHeaderTimeout | duration | no        | 20s           | Download request header read timeout           |
| attempts     | int      | no        | 3             | How many download attempts should be performed |
| cooldown     | duration | no        | 500ms         | Time between the download attempts             |
| cachePath    | path     | no        | (empty)       | Directory for an on-disk cache of downloaded sources (see below) |

`cachePath` (default: empty): directory for an on-disk cache of downloaded sources. When set, blocky sends HTTP
conditional requests (`If-None-Match` / `If-Modified-Since`) and skips re-downloading unchanged lists, serves a source
from disk when its host is temporarily unreachable, and — with `loading.strategy: fast` — seeds lists from disk on
startup so it can answer queries immediately. Validators are kept in memory and reset on restart, so the first refresh
after a restart re-downloads each source. When unset, downloads are fully stateless (nothing is written to disk).
Mount this directory on a persistent volume in containerized setups.
Note: when you remove or change a source URL, its previous cache file is left on disk — blocky does not delete orphaned cache files automatically. They are harmless and bounded; clear the cache directory manually if you want to reclaim the space.

!!! warning "The directory must be writable by blocky"

    If blocky cannot write to `cachePath`, it logs
    `cannot create temp cache file in <path>, serving without caching` and keeps
    resolving normally — only the on-disk cache is disabled, so this degrades
    performance rather than breaking DNS.

    In Docker, blocky runs as **UID 100**. Use the pre-created `/app/cache` directory
    with a named volume, or make your own path writable by UID 100. See
    [writable mounts and file permissions](installation.md#run-blocky).

!!! example

    ```yaml
    loading:
      downloads:
        timeout: 4m
        attempts: 5
        cooldown: 10s
        cachePath: /var/cache/blocky/lists
    ```

    In a container, prefer the pre-created cache directory and mount a named volume
    over it (`-v blocky_cache:/app/cache`):

    ```yaml
    loading:
      downloads:
        cachePath: /app/cache
    ```

### Strategy

See [Init Strategy](#init-strategy).
In this context, "init" is loading and parsing each source, and an error is a single source failing to load/parse.

!!! example

    ```yaml
    loading:
      strategy: failOnError
    ```

### Max Errors per Source

Number of errors allowed when parsing a source before it is considered invalid and parsing stops.
A value of -1 disables the limit.

!!! example

    ```yaml
    loading:
      maxErrorsPerSource: 10
    ```

### Concurrency

Blocky downloads and processes sources concurrently. This allows limiting how many can be processed in the same time.
Larger values can reduce the overall list refresh time at the cost of using more RAM. Please consider reducing this value on systems with limited memory.
Default value is 4.

!!! example

    ```yaml
    loading:
      concurrency: 10
    ```

!!! note

    As with other settings under `loading`, the limit applies to the blocking and hosts file resolvers separately.
    The total number of concurrent sources concurrently processed can reach the sum of both values.
    For example if blocking has a limit set to 8 and hosts file's is 4, there could be up to 12 concurrent jobs.
