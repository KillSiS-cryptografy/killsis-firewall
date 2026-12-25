# killsis-firewall

A small host firewall manager for Linux. You describe what should be open in a
JSON file, it renders an nftables ruleset (iptables if nft is missing) and
applies it. Pure Python 3 standard library, nothing to pip install.

I wrote this because hand-editing nft rules on every box gets old fast, and
most "simple firewall" scripts either open everything or lock you out of SSH
on the first try.

What you get out of the box:

- default-drop input/forward, established/related accepted, invalid dropped
- trusted networks that always get in, blocked networks that never do
- bogon/spoofed-source drops on the external interface
- SYN flood limiting, NULL/Xmas/FIN scan drops, new-connection rate tracking
- SSH connection throttling, per-port rate limits, ICMP echo limiting
- drop logging with a prefix, rate limited so it does not flood your journal
- a log watcher that bans IPs after repeated auth failures, with bans that
  get longer every time the same IP comes back

## Requirements

- Linux with nftables (`nft`) or iptables
- Python 3.8+
- root, but only for actually applying rules

## Quick start

```sh
cp config.example.json config.json
python3 firewall.py check        # validate config, print the ruleset
python3 firewall.py apply        # dry-run by default, prints only
```

Dry-run is on in the example config and I strongly suggest you keep it on
until you have read the rendered ruleset once. When you are happy with it,
set `"dry_run": false` in the config (or pass `--force-apply`) and run:

```sh
sudo python3 firewall.py apply
sudo python3 firewall.py status
```

Seriously: make sure your own IP or network is in `trusted_networks`, or
that your SSH port is in `allowed_tcp`, before applying on a remote box.
The config checker warns you about the SSH case, but it cannot save you
from yourself.

## Config

Everything lives in the JSON config, nothing is baked into the code.
The example file is a decent starting point. The parts people usually touch:

- `allowed_tcp` / `allowed_udp` - ports open to everyone
- `services` - ports open only from a specific source network, e.g. MySQL
  from your LAN only
- `trusted_networks` - CIDRs that skip the rest of the rules and can never
  be banned
- `blocked_networks` - CIDRs dropped on sight
- `external_interface` + `drop_bogons` - drop packets arriving on that
  interface with private/reserved source addresses
- `ssh.max_new_per_minute` - new SSH connections allowed per source IP
- `rate_limits` - per-port new-connection limits
- `ban` - first ban length, escalation multiplier, cap, state file path

Run `check` after every edit. It catches bad CIDRs, bad ports, overlapping
trusted/blocked ranges and a few other ways to shoot yourself in the foot.

## Auto-ban watcher

`watch` reads a log file and matches lines against regex patterns from the
config. Each pattern has a threshold and a time window; cross it and the
source IP lands in the ban state file and, when not in dry-run, in the
`banned4` nft set with a timeout. Repeat offenders get multiplied ban
times (15 min, then 1h, then 4h, ... up to the cap).

```sh
python3 firewall.py watch --log-file /var/log/auth.log          # one pass
sudo python3 firewall.py watch --log-file /var/log/auth.log --follow
```

The example config ships patterns for sshd password failures and invalid
users. Add your own for whatever you run; the regex needs a named group
`(?P<ip>...)` or the first IPv4 address in the line is used.

Manual bans work too:

```sh
python3 firewall.py ban 203.0.113.9 --reason "port scanning all night"
python3 firewall.py unban 203.0.113.9
python3 firewall.py status
```

## Removing it

```sh
sudo python3 firewall.py flush --yes
```

That deletes only the `killsis` nft table. Your other tables, if any,
are left alone. Note that `apply` replaces the whole `killsis` table each
time, so edit the config, not the live rules.

## Tests

```sh
python3 tests/test_firewall.py
```

Plain asserts, no pytest needed. They cover config validation, ruleset
rendering, ban escalation and the watcher logic. They never touch your
real firewall.

## Notes

- IPv6 gets policy, established/related, ICMPv6 limiting and
  trusted/blocked/bogon handling. The dynamic ban set is IPv4 for now.
- Bans survive reboots via the state file and are re-added to the nft set
  on the next `apply`.
- This is a host firewall, not a WAF and not a replacement for patching
  your stuff or using key-only SSH auth.

MIT licensed, see LICENSE.
