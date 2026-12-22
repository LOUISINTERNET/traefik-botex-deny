# botex deny

A [Traefik](https://traefik.io) middleware plugin that refuses clients listed in a directory. A listed client
gets status 429 with `Cache-Control: no-store`; everybody else is served as before. Clients are listed and
taken off again while Traefik runs, without a reload.

It knows the client behind a CDN or a load balancer, where a firewall only sees the proxy.

## The list

A client is an empty file in the directory, named after

- its IPv4 address: `203.0.113.9`
- or the first four groups of its IPv6 /64 network, without leading zeros and without `::`: `2001:db8:5:0`

```sh
touch /var/lib/botex-deny/traefik/203.0.113.9   # refused from the next request on
rm /var/lib/botex-deny/traefik/203.0.113.9      # served again
```

The botex daemon, which finds attackers in access logs, keeps such a directory with
`botex watch -action traefik-deny`. Anything else that creates and removes files will do. If the directory is
missing or empty, nobody is refused.

`/robots.txt` is always answered: search engines take a 429 for it as a sign to stop crawling the whole site.

A file whose modification time lies in the future is taken to end then: the client is told how many seconds are
left (`Retry-After`). It is only told: whoever created the file has to remove it.

```sh
touch -d '+15 minutes' /var/lib/botex-deny/traefik/203.0.113.9   # Retry-After: 900, then 899, ...
```

## Configuration

Install configuration, and the directory mounted into Traefik's container:

```yaml
experimental:
  plugins:
    botex:
      moduleName: github.com/LOUISINTERNET/traefik-botex-deny
      version: v0.1.0
```

```sh
docker run --mount type=bind,src=/var/lib/botex-deny/traefik,dst=/botex-deny,readonly ... traefik
```

Routing configuration, here as labels of an app's container:

```yaml
labels:
  - traefik.http.middlewares.deny.plugin.botex.forwardedHops=0
  - traefik.http.routers.app.middlewares=deny
```

Put it first in the list of a router's middlewares, so that a refused request costs nothing more.

| Option | Default | |
|---|---|---|
| `dir` | `/botex-deny` | the directory of listed clients, as Traefik sees it |
| `forwardedHops` | `0` | how many addresses your proxies add to `X-Forwarded-For` after the client's |

### forwardedHops

Every proxy appends the address it was reached from. The client is the address before the ones your own proxies
added; what stands before it was sent by the client and can be made up.

| In front of Traefik | `X-Forwarded-For` | `forwardedHops` |
|---|---|---|
| nothing | none: the client is the peer | `0` |
| a load balancer | `client` | `0` |
| a CDN and a load balancer | `client, cdn` | `1` |

- Traefik has to trust the proxy in front of it (`entryPoints.<name>.forwardedHeaders.trustedIPs`). Otherwise it
  drops the header, and the client is the proxy.
- The number holds for requests that come through all of the proxies. If the load balancer behind a CDN can be
  reached directly, a client that does so can pass for somebody else: let it accept the CDN only.
- botex has to be given the same number (`-forwarded-hops`).

## If the plugin cannot be loaded

Traefik answers every request on a router with 404 if it cannot load one of the router's plugins, and one plugin
that fails disables all others. Traefik asks the plugin catalog on every start, also for a plugin it has already
downloaded. To do without the catalog, mount a copy of this repository and load it as a local plugin:

```sh
--mount type=bind,src=/path/to/traefik-botex-deny,dst=/plugins-local/src/github.com/LOUISINTERNET/traefik-botex-deny,readonly
--experimental.localPlugins.botex.moduleName=github.com/LOUISINTERNET/traefik-botex-deny
```

## License

MIT
