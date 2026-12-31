# How dfw works

This explains what dfw does inside the host. The rule syntax and day-to-day
use are in the [README](../README.md).

## What dfw does

- Loads a base table that blocks every container before Docker starts
  ([Components](#components), [The base table](#the-base-table)).
- Reads the rules files and keeps a validated copy as the rules in force
  ([Which rules are in force](#which-rules-are-in-force)).
- Watches Docker events, bridges, host addresses and its own table
  ([The `dfw run` loop](#the-dfw-run-loop)).
- Finds each container's veths and addresses, and resolves names and zones
  ([Per-container chains](#per-container-chains), [Resolving rules](#resolving-rules)).
- Leaves networks it doesn't filter open, and remembers them for the next boot
  ([Other networks](#other-networks)).
- Applies the whole table in one transaction and checks the kernel holds it
  ([The `dfw run` loop](#the-dfw-run-loop)).
- Cuts connections the rules no longer allow, and stale ones on reused IPs
  ([The `dfw run` loop](#the-dfw-run-loop)).
- Restores the table if anything else changes it
  ([The `dfw run` loop](#the-dfw-run-loop)).
- Turns on and off with `dfw enable` and `dfw disable`
  ([Enabling and disabling](#enabling-and-disabling)).

## Guarantees

- A container on a filtered network can send or receive nothing outside its
  rules, from its first packet, at boot and while dfw restarts. The two
  exceptions are a root user on the host changing the table (repaired at
  once) and connections that already existed when dfw was enabled (cut by
  `dfw enable`).
- No failure opens anything beyond the rules last applied: new containers
  stay blocked, and others keep the rules they had.
- A rule that can't be parsed or resolved never widens access.
- Editing the rules files changes nothing until the administrator runs
  `dfw apply`, or `dfw run` restarts. Either way, connections the new rules
  don't allow are cut.
- IPv4 and IPv6 are both covered.
- Networks not named by a `network` line are left as Docker made them.

Out of scope: Swarm, overlay, macvlan and ipvlan networks as filtered
networks; rootless or Snap Docker; filtering by domain name or content;
traffic between two filtered networks, which Docker already isolates; and
anyone with Docker API access or root on the host.

## Components

One static Go binary, `dfw`, with no third-party modules. The kernel enforces
every rule; dfw only manages one nftables table, `bridge fw`, through the
system's `nft` and `conntrack` tools.

| | `dfw init` | `dfw run` |
|---|---|---|
| **Job** | Load the base table if it is missing or damaged | Keep the table in line with the rules and Docker |
| **Started by** | `ExecStartPre=` in a `docker.service` drop-in, ordered after `nftables.service` | `dfw.service`, after `docker.service`, `Restart=always` |
| **If it fails** | Docker doesn't start | Existing rules stay; new containers stay blocked |

Because `dfw init` runs before every Docker start, at boot or on socket
activation, Docker never runs without the table. It has its own 60-second
timeout and leaves an intact table untouched, so containers keep their rules
when Docker restarts. Nothing removes the table except `dfw disable`.

The other commands are `dfw check [FILE]` (read-only review),
`dfw diff [FILE]` (what `dfw apply` would change), `dfw stats [NAME]`
(connection counts), `dfw enable`, `dfw apply`, `dfw disable`, `dfw active`
(used by the package's `prerm`) and `dfw version`.

## The base table

Every frame from a container enters its bridge on the container's veth, and
every frame to it leaves on that veth. Two base chains at priority −150,
after bridge conntrack (−200) and before `br_netfilter` (0), therefore see
all container traffic. A third, on the output hook, checks the frames the
host itself sends into a bridge:

```
table bridge fw {
  set open_bridges { type ifname }          # bridges dfw leaves alone
  set peers4 { type ipv4_addr; flags interval; }  # filtered containers'
  set peers6 { type ipv6_addr; flags interval; }  # addresses
  set port_mac { type iface_index . ether_addr }  # each filtered port's
  set port_ip4 { type iface_index . ipv4_addr }   # identity (and port_arp,
  set port_ip6 { type iface_index . ipv6_addr }   # port_nd, port_ndd)
  map out_by_port { type iface_index : verdict }
  map in_by_port  { type iface_index : verdict }

  chain from_container {
    type filter hook prerouting priority -150; policy accept;
    iif vmap @out_by_port
    iifname "veth*" meta ibrname != @open_bridges counter drop
  }
  chain to_container {
    type filter hook postrouting priority -150; policy accept;
    oif vmap @in_by_port
    oifname "veth*" meta obrname != @open_bridges counter drop
  }
  chain from_host {
    type filter hook output priority -150; policy accept;
    oifname "veth*" ip saddr @peers4 counter drop
    oifname "veth*" ip6 saddr @peers6 counter drop
  }
  chain guard_out { ... }    # checks every container's chains start with
  chain guard_in { ... }
  chain related_out { ... }  # what a container sends as related to a connection
  # (Per-container chains)
}
```

A veth with no entry in the maps is dropped unless its bridge is in
`open_bridges`. That is what blocks a new container from its first packet:
Docker attaches the veth before the container runs, and nothing passes until
dfw adds the veth to the maps. A veth not yet on a bridge carries nothing
beyond the host.

The maps are keyed by interface index, not name, so a restarted container
gets a new key and can't inherit old rules. Veths of a filtered container on
an unfiltered network map to `drop`.

Inbound rules trust the source address, which `c<id>_out` pins to the
sender's own for every frame a container sends. A frame the host routes into
a bridge, such as one to a published port, carries whatever source its sender
chose. Containers on a filtered network reach each other through the bridge,
never through the host, so `from_host` drops any frame the host sends into a
veth from a filtered container's address. Otherwise a LAN host could send
one-way UDP to a published port as a peer the rules trust.

Because the chains run before Docker's DNAT, outbound rules see the address
the container dials. Inbound rules see the client as it arrives: external
clients of a published port keep their address, and clients through
`docker-proxy` arrive from the network gateway.

## Other networks

dfw can't tell which bridges are filtered until Docker says so, and at boot
Docker isn't running yet. So the table blocks veths on every bridge except
those in `open_bridges`, the bridges dfw knows are not filtered.

While `dfw run` is up, a new bridge named the way Docker names a network's
bridge by default (`br-` and 12 hex digits) stays blocked until Docker lists
its network, since Docker creates the bridge first. A bridge with any other
name may also be a filtered network's (with a custom
`com.docker.network.bridge.name`), so while any filtered network is missing,
bridges Docker doesn't list stay blocked, and dfw logs a warning for each.
Once every filtered network exists, no unlisted bridge can be one's, so those
are opened, for as long as they exist. dfw reads the networks after the
interfaces, so a bridge is never judged by a network listing older than it.

`dfw run` updates the set as bridges and networks come and go, and saves it
in `/var/lib/dfw/open-bridges` with the `network` lines it was made for. At
boot, `dfw init` loads the saved bridges only if those lines match the
current rules; otherwise every bridge stays blocked until `dfw run` starts.

## Per-container chains

For each container on a filtered network, `dfw run` creates chains
`c<id>_out` and `c<id>_in` with their sets, and points the container's veths
on filtered networks at them (one veth per network, same chains). dfw finds
each veth by the MAC Docker gave the container on that network, and takes it
only if it is on that network's bridge, since the container may change its
MACs.

Each chain first jumps to a guard chain that all containers share,
`guard_out` or `guard_in`. A guard holds the checks that don't depend on the
rules, against the sets `port_mac`, `port_arp`, `port_ip4`, `port_ip6`,
`port_nd` and `port_ndd`, which hold every filtered port's MAC and
addresses keyed by its interface index, so a frame only ever matches the
identity of the port it uses. A guard accepts or drops every frame except
those of the port's own addresses that start a connection, or go on with one
the rules haven't judged yet, which return to the container's chain to meet
its rules.

`guard_out` and then `c<id>_out`, in order:

1. Drop anything but ARP, IPv4 and IPv6, and frames whose source MAC, IP or
   ARP sender isn't the container's own on that port. The ethertype check is
   the first rule and runs before any accept, so a frame a container can forge
   with `CAP_NET_RAW` is caught no matter its contents: a VLAN-tagged frame
   (802.1Q or 802.1ad) carries the tag's ethertype (`0x8100`/`0x88a8`), which
   is none of the three, so it is dropped here; nftables never reads the inner
   header as if it were IP.
2. Accept the container's own ARP, at most its plain size. Accept IPv6
   neighbour discovery only from its own addresses, with hop limit 255, at
   most 32 bytes (one link-layer address option), to link-local, link-local
   multicast (`ff02::/16`) or on-link destinations. So neither is routed or
   carries a payload.
3. Accept the packets of an established connection that the rules let
   through earlier, which bears their mark (below). Drop those of one marked
   as refused.
4. Pass anything else that isn't `new` or `established` to `related_out`,
   which accepts what is related to a connection with that mark, such as an
   ICMP error, only from the end it says it comes from (below), and drops the
   rest. Drop all replies. An established connection that gets here lacks its
   mark, and is judged as if it were new.
5. Count connections that don't have the mark yet against each line
   `dfw stats` shows, without a verdict, then mark as let out (below) and
   accept those matching the outbound allow sets.
6. Count and drop.

`guard_in` and `c<id>_in` are the same without the source checks (they
accept any ARP and any neighbour discovery with hop limit 255), plus a drop
for IP frames not addressed to the container, so frames the bridge floods to
every port can't reach the wrong container as "established". They accept
what is related to a connection as they do its own packets, by its mark, and
mark what they accept as let in. The last rule of `c<id>_in` marks the
connection as refused, then drops it.

Allow sets are per container and per family: addresses and ranges for any
protocol, address · protocol · port for port rules, and addresses for
`:icmp`, which accept only echo requests: an ICMP error about a connection
passes as `related` to it, so a ping is the only ICMP message a rule needs to
start. An empty set is left out, with its rule. Container names are resolved
through the Docker API, never DNS.

Each line `dfw stats` shows (one peer and port) has a named counter,
`c<id>_out_<hash>` or `c<id>_in_<hash>`, where the hash is of the line's
text, and is counted by rules with the line's own addresses inline, placed
before the accepts so that they see every new connection: one rule per
address (with its protocol and port), or, past four, one per kind, protocol
and port with the addresses in an anonymous set. Conntrack calls a
connection new until its other end answers, so every packet of one that is
never answered, such as one-way UDP, gets to these rules. They count it only
while it lacks the mark the accept gives it, so once. A connection that
matches overlapping lines counts on each. The drop rules count into
`c<id>_out_drop` and `c<id>_in_drop`. `dfw stats` reads them from the table
and finds a line's counter by the same hash. Since every change replaces the
whole table, the counts start again from zero.

**Load cost:** every change replaces the whole table, and while the kernel
loads it, it holds nftables' commit lock, which Docker's own `iptables` calls
for each container it starts or stops wait for. The kernel spends far more on
a set than on a rule (an anonymous set costs it a pass over the whole
transaction and over the table's other sets, and a set of ranges paired with
ports splits every range into prefixes), so the table keeps its sets few:
identity sets shared by every port, guards shared by every container, no
empty sets, and counting rules without sets where they can. With 100
containers and 700 rules, loading takes about half a second.

**Marks:** that conntrack calls a connection established doesn't show that the
rules let it through. Conntrack confirms what the host routes, such as traffic
to a published port, before the bridge sees it. The frame may then be dropped
because the rules refuse it, its port is still blocked or its source is forged,
or never be sent, as when the container doesn't answer ARP; and a compromised
container could still answer it. So a container's chains mark each connection
they accept, with bit `0x20000000` of the conntrack mark when its outbound rules
do and `0x10000000` when its inbound rules do. The packets that follow pass a
container's port only with the mark of its own rules: the outbound one on
connections it started, the inbound one on the others. On a connection that
lacks it, the guards drop every reply, and the rules judge what the end that
started it sends, as if it were new. So one that was tracked before the rules
could let it through, such as while the container's port was still blocked,
passes once they do, as soon as that end sends again.

Conntrack doesn't ask who sent an ICMP error. It relates it to the connection
of the packet it quotes, as if the end that received that packet had sent it,
and checks only that it is addressed to the packet's sender. An error for a
container may come from any router on the way, so it passes by the
connection's mark. But one that a container sends could be about a connection
between two others, to make it fail or to reach an end that no rule lets the
container reach. So `related_out` accepts what a container sends as related to
a connection only if the end it stands for is the container: the address that
end has in the connection (`ct original saddr` or `ct reply saddr`, by the
direction) must be one of the port's own. A container can then send errors
only about its own connections that its rules let through, and only to their
other end.

dfw sets bit `0x40000000` on connections a container's inbound chain refuses,
and drops them both ways. Each time the table changes, it deletes the connections
with this mark, so ones the new rules allow can start at once; the rest are
refused and marked again.

A connection that a conntrack helper expects starts with the marks of the one
that announced it. So it passes if it goes the same way, or if both ends are
filtered containers, and is dropped otherwise.

Versions up to 0.2.3 didn't mark what they let through. When `dfw run` starts
with the table of such a version, it sets both marks on the tracked connections
of the containers in that table, with `conntrack -U`: before it loads its own
table, and once more right after for those that started meanwhile. So what was
tracked before an upgrade goes on as it did, whether or not the rules had let
it through. If the marking fails, dfw logs a warning, and each of those
connections waits until the end that started it sends again.

## Resolving rules

- `[name]` is every running container on the filtered networks with that
  container or compose service name, with all its filtered addresses. No
  match resolves to nothing, which `dfw check` reports. The container name
  is chosen by whoever creates the container. The compose service name comes
  from the `com.docker.compose.*` labels, which an image can also set (with
  `LABEL`), so that a hostile image would get another service's rules. dfw
  therefore counts the service only on a container named the way Compose
  names one: `<project>-<service>-<N>`, or `<project>-<service>-run-<id>`,
  as its labels say. Otherwise it ignores the labels, and warns if a rule
  names the service. A container with `container_name:` is matched by that
  name.
- Zones are computed per container. `host` is the host's own addresses plus
  the gateways of the container's filtered networks; `lan`, `rfc1918` and
  `internet` exclude it. `internet` also excludes loopback, link-local,
  multicast, 100.64.0.0/10, unroutable ranges and the IPv6 ranges that embed
  IPv4 (which could otherwise reach `lan` or `host`). `any` is every IPv4
  and IPv6 address, `host` included.
- `dns` is the container's upstream servers on port 53, taken from settings
  the host's administrator controls: the container's `dns:` option, else
  `daemon.json`, else the host's resolv.conf (or, when systemd-resolved's
  stub 127.0.0.53 is the only server there, its list of upstreams in
  `/run/systemd/resolve/resolv.conf`, as Docker does). Never the container's
  own resolv.conf, which it can write. Loopback servers are reached by
  Docker from the host, so they can't be filtered and aren't included. A
  container that can look names up this way, with no rule that allows it,
  gets a warning that says why. From Docker 28, the same
  goes for every server Docker takes from the host's resolv.conf: a
  container with no `dns:` option, on a host with none in `daemon.json`,
  has no `dns` servers, and its lookups work without a rule. On Docker's
  default `bridge` network, which has no embedded resolver, the container
  asks the servers itself, and Docker falls back to 8.8.8.8 and 8.8.4.4
  when no other server is left, and so does dfw.
- A container in another's network namespace (`--network container:NAME`)
  sends through that container's veth, so it gets that container's rules.
  A rule naming it matches nothing; when one does, dfw lists the running
  containers to say whose network it uses.

## The `dfw run` loop

A single goroutine handles events one at a time:

1. It reads `GET /events` from `/var/run/docker.sock` (only `GET` endpoints
   are used) and coalesces bursts into one reconcile.
2. It reconciles fully at start, on reconnecting to Docker, on `SIGHUP` (sent
   by `dfw apply` through `systemctl reload`), when a bridge appears or
   disappears, when a host address (other than loopback or link-local) is
   added or removed, every 30 seconds, and 2 seconds after a failure.
3. A reconcile reads the containers on the filtered networks, finds their
   veths, resolves the rules, renders the whole table and applies it as one
   `nft -f` transaction (`add table; delete table; table {...}`). This is
   atomic and repairs any drift.
4. It reads the table back with `nft -j list table` and compares it with what
   was intended.
5. Before a veth new to the rules is opened, the tracked connections of its
   addresses are deleted with `conntrack -D`, so a dead container's
   `established` entry can't reach a new one that reuses the IP. If that
   fails, the container stays blocked and it is retried. Each `conntrack -D`
   reads every tracked connection, so dfw first lists them once, with
   `conntrack -L`, and runs it only for the addresses that have any.
6. Once the new table is in place, connections that lost their permission
   are cut, each once. If a container lost only single addresses or other
   containers, only its connections with those are cut; for any wider range,
   all its connections of that IP version are, and allowed ones reconnect. An
   address its container no longer has loses all of them. If a cut fails, it is
   retried on every reconcile; until then the connection survives,
   and `dfw apply` keeps waiting (up to 30 s).
7. It subscribes to nftables change notifications (`NFNLGRP_NFTABLES`). If
   the table changes or disappears outside dfw, it restores it within a
   second (repairs are at most one per second), even while a reconcile waits
   for Docker to answer, and the 30-second reconcile checks it too. Connections
   that the rules don't allow may have started while the table was gone or
   changed, and whatever changed it may have marked them as let through, so
   after a repair it cuts every container's connections, and allowed ones
   reconnect. It does the same if
   it starts and finds no table. dfw's own loads notify too: when the
   ruleset's generation is still the one the table read back as intended at,
   right after it was loaded, nothing has changed since, and it isn't read
   again.

`nft` is called by absolute path with the ruleset on stdin. The ruleset holds
only values already parsed into typed form (addresses, prefixes, integers,
hex container IDs, interface indexes), plus the names of the bridges in
`open_bridges`, which are written only if they consist of letters, digits,
`-`, `_` and `.` (at most 15). No other text from the rules files or from
Docker is copied into it.

Veths are found through netlink namespace IDs: `RTM_GETNSID` for the
container's PID (assigning an ID with `RTM_NEWNSID` if it has none), then
`RTM_GETLINK` with `IFLA_TARGET_NETNSID` to read the container's interfaces,
matched to its endpoints by MAC, and their peer indexes on the host. dfw never enters a container's namespace, and checks
the container's identity again afterwards in case the PID was reused.

`dfw.service` runs with `CapabilityBoundingSet=CAP_NET_ADMIN` only,
`RestrictAddressFamilies=AF_UNIX AF_NETLINK`, `NoNewPrivileges=yes`,
`ProtectSystem=strict` (state in `/var/lib/dfw`), a system-call filter and
systemd's other sandboxing options.

## Which rules are in force

- A running `dfw run` never reads the rules files on its own. `dfw apply`
  validates them, refuses if any line has an error, saves them as the active
  rules in `/var/lib/dfw/rules.json`, sends `SIGHUP` to `dfw run`, and waits
  up to 30 seconds for it to confirm through `/var/lib/dfw/applied`. `dfw run`
  confirms only once the table holds the rules and every connection that lost
  its permission is cut. `dfw apply` refuses if `dfw.service` isn't running.
- When `dfw run` starts, it makes the files the active rules if they are
  valid; otherwise it logs the errors and keeps the active ones. A typo saved
  before a reboot changes nothing.
- Its first apply compares each container's sets with the table it started
  with. A container whose sets lost anything (edited rules, a peer renamed or
  readdressed while `dfw run` was down) has all its connections cut, and
  allowed ones reconnect. `dfw run` deletes `/var/lib/dfw/applied` before
  every change to the table and writes it back once the cuts it needs are
  done. If it is missing or names other rules at start (an earlier `dfw run`
  or `dfw enable` stopped before its cuts were done), every container's
  connections are cut, as `dfw enable` does.

## Enabling and disabling

`dfw enable` refuses if `dfw.service` is already running (that is
`dfw apply`'s job), if the rules have errors, or if the kernel lacks
`nft_meta_bridge` or `nf_conntrack_bridge`, which it learns from `nft -c`
(the kernel checks a rule that needs each, then discards it). Otherwise it
saves them as the active rules, loads the base table and every container's rules in one transaction, then deletes the
tracked connections of every filtered container, so forbidden ones are cut
and allowed ones reconnect. It then writes the `docker.service` drop-in and enables and starts
`dfw.service`.

`dfw disable` stops and disables `dfw.service`, removes the drop-in, then
deletes the table.

Image builds on a filtered network don't work: their ports have no container
behind them and stay blocked. `dfw run` warns about a port on a filtered
bridge once it has had no container behind it for 10 seconds.

## Failure behaviour

| Event | Result |
|---|---|
| `dfw init` fails | Docker doesn't start |
| `dfw run` is down, or the Docker socket is unavailable | Running containers keep their rules. New containers on filtered networks, and on networks created meanwhile, stay blocked. Peer IP changes aren't picked up. `dfw run` retries |
| Docker can't answer about one running container | It keeps the veths and addresses last read, under the active rules; logged as an error on every reconcile. One dfw run hasn't read yet stays blocked |
| A ruleset is rejected | The previous table stays in force: new containers stay blocked, others keep their previous rules, including permissions being removed. Retried; `dfw apply` reports a timeout |
| Cutting connections fails | A new container stays blocked; a connection that lost its permission survives until a retry succeeds, and `dfw apply` waits for that, reporting a timeout after 30 s |
| The rules files have errors | `dfw apply` and `dfw enable` refuse; at start, the rules last applied are kept |
| Root deletes or changes the table (`nft flush ruleset`, restarting `nftables.service`) | Restored as soon as the change notification arrives; containers are unfiltered for that moment |
| A filtered container is also on an unfiltered bridge network | Its veth there maps to `drop`, unfiltered only until Docker reports the container. Logged as an error on every reconcile. On macvlan, ipvlan or overlay it can't be dropped |
| Privileged container | Filtered at its veth, but can escape to the host |

Docker reports a starting container about a second after its process starts,
and dfw can only open its allowed traffic then. Dropped TCP connection
attempts are retried after about a second.

## Package

`dfw`, for amd64 and arm64. `Depends: nftables, conntrack`,
`Recommends: docker-ce | docker.io`. It installs `/usr/sbin/dfw`,
`dfw.service`, `/etc/dfw/rules` (a conffile with commented examples) and
`/usr/lib/modules-load.d/dfw.conf` (loads `nf_conntrack_bridge`).

- **Install** activates nothing, even after a reboot. `dfw.service` starts
  only once `dfw enable` has written the drop-in, so starting it by hand
  before that does nothing.
- **Upgrade** restarts `dfw.service` only if it is running. The table stays
  in the kernel throughout, so no allowed connection drops.
- **Remove** is refused while dfw is active, since the drop-in would point at
  a missing binary.

## Tests

- `go test ./...`: rule parsing (malformed input included), zone expansion,
  range arithmetic, and generated rulesets compared with golden files and, as
  root, loaded into the real `nft`.
- `test/gate.sh`: checks the kernel and Docker behaviour dfw depends on
  (`ct state` in a bridge table, the addresses the chains see, first packets
  never escaping, where DNS lookups leave from). At start, `dfw run` warns if
  Docker's major version isn't one this test has passed on.
- `test/integration.sh` and `test/reboot.sh`: end-to-end behaviour, including
  every guarantee above, across reboots, upgrades and package removal.

All three scripts need root on a disposable Debian 13 machine;
`test/vm.sh` creates one. `test/ci.sh` runs everything CI runs in one go:
the checks and the package build on your machine, the rest in that VM.
