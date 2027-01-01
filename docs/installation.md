# Installation

You can choose one of the following installation options:

* Run as standalone binary
* Run as docker container

## Prepare your configuration

Blocky supports single or multiple YAML files as configuration. Create new `config.yml` with your configuration
(see [Configuration](configuration.md) for more details and all configuration options).

Simple configuration file, which enables only basic features:

```yaml
upstreams:
  groups:
    default: # (1)!
      - 46.182.19.48
      - 80.241.218.68
      - tcp-tls:fdns1.dismail.de:853
      - https://dns.digitale-gesellschaft.ch/dns-query
blocking:
  denylists:
    ads: # (2)!
      - https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts
  clientGroupsBlock:
    default:
      - ads
ports:
  dns: 53 # (3)!
  http: 4000
```

1.  Upstream DNS resolvers blocky forwards allowed queries to. Plain IPs as well as `tcp-tls:` (DoT) and `https://` (DoH) endpoints are supported.
2.  A named denylist group. Each entry is a URL or local file with hosts/domains to block; reference it from `clientGroupsBlock`.
3.  Listening ports — `dns` serves DNS (UDP/TCP), `http` serves the REST API and Prometheus metrics.

## Run Blocky

=== "Standalone binary"

    Download the binary file from [GitHub](https://github.com/0xERR0R/blocky/releases) for your architecture and
    run `./blocky --config config.yml`.

    !!! warning

        To bind a **privileged port (< 1024, e.g. 53 or 853)** as a non-root user on
        Linux, the binary needs the `NET_BIND_SERVICE` capability. Add it with
        `setcap 'cap_net_bind_service=+ep' ./blocky`, run as root (not recommended),
        or configure a port >= 1024.

        If Blocky runs under a **restricted capability bounding set** (for example a
        hardened `systemd` unit, or a container that drops capabilities), use
        `setcap 'cap_net_bind_service=+p' ./blocky` instead. Blocky raises the
        capability to effective itself at startup, which avoids the
        `operation not permitted` exec error that `+ep` triggers when the capability
        is not in the bounding set.

=== "Docker"

    !!! note "Running under a restricted runtime"

        The container image is capability-aware. The binary ships with
        `cap_net_bind_service=+p` (permitted only), so the container starts even under
        a restricted runtime that drops all capabilities (for example the Kubernetes
        *Restricted* Pod Security Standard, `capabilities: drop: [ALL]`).

        - On **ports >= 1024** no capability is required.
        - On **privileged ports (< 1024, e.g. 53/853)** Blocky needs `NET_BIND_SERVICE`.
          With the default runtime capability set it is already present and Blocky
          enables it automatically. Under `drop: [ALL]`, grant it back (Kubernetes
          `securityContext.capabilities.add: ["NET_BIND_SERVICE"]`, or
          `docker run --cap-add NET_BIND_SERVICE`) or configure a port >= 1024.

    !!! note "Writable mounts and file permissions"

        The container runs as the unprivileged user `blocky` (**UID 100**, primary **GID 0**). A
        named group `blocky` (**GID 100**) is also defined, so `user: "blocky:blocky"` works. Any directory Blocky
        writes to - the query log target, or `loading.downloads.cachePath` - must be
        writable by that user, otherwise Blocky logs a `permission denied` error and
        continues without writing.

        The image ships `/app/cache` and `/logs` pre-created and owned by UID 100, so
        mounting a **named volume** over either path works with no host-side setup:

        ```sh
        docker run -v blocky_cache:/app/cache ... spx01/blocky
        ```

        A **bind mount** always keeps the host directory's ownership, so it needs one of:

        - `chown -R 100:100 /path/on/host` before starting the container, or
        - run as the host user that owns the directory:
          `docker run -u "$(id -u):$(id -g)" ...`, or in compose
          `user: "1000:1000"`.

        Read-only mounts such as `config.yml` are unaffected.

    Blocky docker images are deployed to DockerHub (`spx01/blocky`) and GitHub Container Registry (`ghcr.io/0xerr0r/blocky`).

    === "docker run"

        Execute the following command from the command line:

        ```sh
        docker run --name blocky -v /path/to/config.yml:/app/config.yml -p 4000:4000 -p 53:53/udp spx01/blocky
        ```

    === "docker-compose"

        Create the following `docker-compose.yml` file:

        ```yaml
        version: "2.1"
        services:
          blocky:
            image: spx01/blocky
            container_name: blocky
            restart: unless-stopped
            # Optional the instance hostname for logging purpose
            hostname: blocky-hostname
            ports:
              - "53:53/tcp"
              - "53:53/udp"
              - "4000:4000/tcp"
            environment:
              - TZ=Europe/Berlin # Optional to synchronize the log timestamp with host
            volumes:
              # Optional to synchronize the log timestamp with host
              - /etc/localtime:/etc/localtime:ro
              # config file
              - ./config.yml:/app/config.yml:ro
        ```

        Then start the container with:

        ```sh
        docker-compose up -d
        ```

## Container configuration file

You can define the location of the config file in the container with environment variable `BLOCKY_CONFIG_FILE`.
Using this environment variable a folder containing configuration files can also be specified.
Default value is `/app/config.yml`.

!!! note "Legacy: `CONFIG_FILE`"

    Older Blocky versions used `CONFIG_FILE` instead of
    `BLOCKY_CONFIG_FILE`. The legacy name is still accepted as a
    fallback when `BLOCKY_CONFIG_FILE` is unset. New deployments
    should use `BLOCKY_CONFIG_FILE`.

## Restart an unhealthy container

Unlike Docker Swarm, Docker Compose doesn't restart a container that becomes unhealthy. With the environment variable
`BLOCKY_EXIT_ON_UNHEALTHY`, the healthcheck of the image ends Blocky instead, and the restart policy starts it again.

| Value              | Behavior                                                                            |
| ------------------ | ----------------------------------------------------------------------------------- |
| less than 1        | disabled (default: `0`)                                                             |
| 1 or more          | Blocky is ended after this number of consecutive failed healthchecks                |
| not a whole number | disabled, the healthcheck logs a warning                                            |

!!! example

    ```yaml
    services:
      blocky:
        image: spx01/blocky
        restart: unless-stopped
        environment:
          - BLOCKY_EXIT_ON_UNHEALTHY=3
    ```

Failures count only after the first successful healthcheck, so a slow start doesn't cause a restart loop. A Blocky that
never becomes healthy is therefore not ended.

Blocky is asked to shut down gracefully first. If it is still running 15 seconds later, the next failed healthcheck
forces it to exit, and the stacks of its goroutines are written to the container log.

!!! note

    - Use the restart policy `unless-stopped` or `always`. Blocky exits with code 0 after a graceful shutdown, which
      `on-failure` doesn't restart.
    - Docker's own `retries` setting (default: 3) is independent of this value. Use the same number for both if Blocky
      should be ended when Docker reports it as unhealthy.
    - With a value of `1`, a single timeout is enough to restart Blocky.
    - Every run of `blocky healthcheck` in the container counts, also one started by hand with `docker exec`.
    - A custom `healthcheck` in the compose file must run `/app/blocky healthcheck`, otherwise the variable has no effect.
      Its `timeout` must be longer than 2 seconds, which is how long the healthcheck waits for an answer. Docker kills a
      healthcheck that takes longer than its `timeout` (image default: 3 seconds), and its failure isn't counted then.
    - The container needs its own PID namespace (no `pid: host`) and a writable `/dev/shm`, which are both the default.

## Advanced docker-compose setup

Following example shows, how to run blocky in a docker container and store query logs on a SAMBA share. Local black and
allowlists directories are mounted as volume. You can create own black or allowlists in these directories and define the
path like '/app/allowlists/allowlist.txt' in the config file.

!!! example

    ```yaml
    version: "2.1"
    services:
      blocky:
        image: spx01/blocky
        container_name: blocky
        restart: unless-stopped
        ports:
          - "53:53/tcp"
          - "53:53/udp"
          - "4000:4000/tcp" # Prometheus stats (if enabled)
        environment:
          - TZ=Europe/Berlin
        volumes:
          # config file
          - ./config.yml:/app/config.yml:ro
          # write query logs in this volume
          - queryLogs:/logs
          # put your custom allow/denylists in these directories
          - ./denylists:/app/denylists/
          - ./allowlists:/app/allowlists/

    volumes:
      queryLogs:
        driver: local
        driver_opts:
          type: cifs
          # uid=100 is required: the share is mounted root-owned by default and
          # Blocky runs as UID 100, which could then not write the query logs
          o: username=USER,password=PASSWORD,uid=100,gid=100,rw
          device: //NAS_HOSTNAME/blocky
    ```

    !!! note

        The `./denylists` and `./allowlists` bind mounts above are only read by Blocky,
        so they need no ownership changes. See the permission note under
        [Run Blocky](#run-blocky) if you add a writable bind mount.

## Multiple configuration files

For complex setups, splitting the configuration between multiple YAML files might be desired. In this case, pass a folder containing YAML files on startup and Blocky merges all the files.

```sh
./blocky --config ./config/
```

See [Multiple configuration files](configuration.md#multiple-configuration-files) for the merge order and rules.

## Other installation types

!!! warning

    These projects are not associated with Blocky devs and are listed here for convenience.

### Arch Linux via AUR

See [https://aur.archlinux.org/packages/blocky/](https://aur.archlinux.org/packages/blocky/)

### Alpine Linux

See [https://pkgs.alpinelinux.org/packages?name=blocky&branch=edge&repo=&arch=](https://pkgs.alpinelinux.org/packages?name=blocky&branch=edge&repo=&arch=)

### CentOS/Debian/Fedora install script

See [https://github.com/m0zgen/blocky-installer](https://github.com/m0zgen/blocky-installer)

### FreeBSD

See [https://www.freebsd.org/cgi/ports.cgi?query=blocky&stype=all](https://www.freebsd.org/cgi/ports.cgi?query=blocky&stype=all)

### Gentoo

See the [Gentoo Wiki](https://wiki.gentoo.org/wiki/Project:GURU/Information_for_End_Users) to enable the GURU repository, then run `emerge net-dns/blocky`.

### NixOS

Add `pkgs.blocky` as a module:

```nix
services.blocky = {
  enable = true;

  settings = {
    # anything from config.yml
  };
};
```

### macOS via Homebrew

See [https://formulae.brew.sh/formula/blocky](https://formulae.brew.sh/formula/blocky)

### TrueNAS SCALE via TrueCharts

See [https://truecharts.org/charts/stable/blocky/](https://truecharts.org/charts/stable/blocky/)
(TrueCharts is not an official TrueNAS project)

## Companion projects

!!! warning

    These projects are not associated with Blocky devs and are listed here for convenience.

### Lists updater

[Blocky lists updater](https://github.com/shizunge/blocky-lists-updater) updates list related configuration without restarting blocky DNS.

### Web UIs

- [Blocky Frontend](https://github.com/Mozart409/blocky-frontend) provides a Web UI to control blocky.
See linked project for installation instructions.

- [BlockyUI](https://github.com/GabeDuarteM/blocky-ui) provides a fully featured and modern Web UI for managing your Blocky DNS server.

- [Blocky Visor](https://github.com/JCHHeilmann/blocky-visor) is a static SPA dashboard with live metrics and DNS query testing. Comes with an optional Go sidecar that adds historical analytics based on parsing Blocky's log files, log viewing, and config editing.

- [Blocky Blocking Editor](https://github.com/scambra/blocky-blocking-editor/) is a graphical editor for blocking settings, with support for deny/allow lists, schedules, per-client rules, generating the blocky config. Includes a Docker example deployment, with automatic restart of blocky.

- [Blocky DNS](https://pkg.greelan.net/#os-blocky-greelan) is an [OPNsense](https://opnsense.org/) community plugin that installs Blocky and puts its whole configuration and log in the OPNsense web UI.
