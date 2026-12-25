#!/usr/bin/env python3
import argparse
import ipaddress
import json
import os
import re
import shutil
import subprocess
import sys
import time

DEFAULTS = {
    "backend": "auto",
    "dry_run": True,
    "external_interface": "",
    "policies": {"input": "drop", "output": "accept", "forward": "drop"},
    "allowed_tcp": [],
    "allowed_udp": [],
    "services": [],
    "trusted_networks": [],
    "blocked_networks": [],
    "bogon_networks": [],
    "drop_bogons": False,
    "ssh": {"port": 22, "max_new_per_minute": 4},
    "syn_flood": {"rate_per_second": 25, "burst": 50},
    "icmp": {"echo_rate_per_minute": 60},
    "port_scan": {"enabled": True, "track_timeout_seconds": 60, "max_new_per_minute": 30},
    "rate_limits": [],
    "logging": {"enabled": True, "prefix": "killsis-drop: ", "rate_per_minute": 5},
    "ban": {"base_minutes": 15, "multiplier": 4, "max_minutes": 10080, "state_file": "bans.json"},
    "watch": {"log_file": "/var/log/auth.log", "patterns": []},
}

IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def deep_merge(base, override):
    out = dict(base)
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(out.get(key), dict):
            out[key] = deep_merge(out[key], value)
        else:
            out[key] = value
    return out


def load_config(path):
    with open(path) as fh:
        raw = json.load(fh)
    if not isinstance(raw, dict):
        raise ValueError("config root has to be a JSON object")
    return deep_merge(DEFAULTS, raw), raw


def parse_net(value):
    return ipaddress.ip_network(value, strict=False)


def check_port(value):
    return isinstance(value, int) and not isinstance(value, bool) and 1 <= value <= 65535


def validate(cfg, raw=None):
    errors = []
    warnings = []
    if raw:
        for key in raw:
            if key not in DEFAULTS:
                warnings.append("unknown config key: %s" % key)
    if cfg["backend"] not in ("auto", "nftables", "iptables"):
        errors.append("backend must be auto, nftables or iptables")
    for chain, policy in cfg["policies"].items():
        if chain not in ("input", "output", "forward"):
            errors.append("unknown policy chain: %s" % chain)
        if policy not in ("accept", "drop"):
            errors.append("policy for %s must be accept or drop" % chain)
    for name in ("allowed_tcp", "allowed_udp"):
        seen = set()
        for port in cfg[name]:
            if not check_port(port):
                errors.append("%s has an invalid port: %r" % (name, port))
            elif port in seen:
                warnings.append("%s lists port %d twice" % (name, port))
            seen.add(port)
    for svc in cfg["services"]:
        if not isinstance(svc, dict) or not check_port(svc.get("port")):
            errors.append("service entry with invalid port: %r" % (svc,))
            continue
        if svc.get("proto", "tcp") not in ("tcp", "udp"):
            errors.append("service on port %s has bad proto: %r" % (svc["port"], svc.get("proto")))
        if svc.get("source"):
            try:
                parse_net(svc["source"])
            except ValueError:
                errors.append("service on port %s has bad source network: %r" % (svc["port"], svc["source"]))
    nets = {}
    for name in ("trusted_networks", "blocked_networks", "bogon_networks"):
        nets[name] = []
        for value in cfg[name]:
            try:
                nets[name].append(parse_net(value))
            except ValueError:
                errors.append("%s has an invalid network: %r" % (name, value))
    for trusted in nets["trusted_networks"]:
        for blocked in nets["blocked_networks"]:
            if trusted.version == blocked.version and trusted.overlaps(blocked):
                warnings.append("trusted %s overlaps blocked %s, blocked wins" % (trusted, blocked))
    ssh = cfg["ssh"]
    if ssh.get("port") is not None:
        if not check_port(ssh["port"]):
            errors.append("ssh.port is invalid: %r" % (ssh["port"],))
        elif ssh["port"] not in cfg["allowed_tcp"] and not any(
            s.get("port") == ssh["port"] and s.get("proto", "tcp") == "tcp" for s in cfg["services"] if isinstance(s, dict)
        ):
            warnings.append("ssh port %d is throttled but not in allowed_tcp, you may lock yourself out" % ssh["port"])
        if not isinstance(ssh.get("max_new_per_minute"), int) or ssh["max_new_per_minute"] < 1:
            errors.append("ssh.max_new_per_minute must be a positive number")
    for name, fields in (
        ("syn_flood", ("rate_per_second", "burst")),
        ("icmp", ("echo_rate_per_minute",)),
        ("port_scan", ("track_timeout_seconds", "max_new_per_minute")),
        ("logging", ("rate_per_minute",)),
        ("ban", ("base_minutes", "multiplier", "max_minutes")),
    ):
        for field in fields:
            value = cfg[name].get(field)
            if not isinstance(value, (int, float)) or isinstance(value, bool) or value < 1:
                errors.append("%s.%s must be a positive number" % (name, field))
    if cfg["ban"]["max_minutes"] < cfg["ban"]["base_minutes"]:
        errors.append("ban.max_minutes is smaller than ban.base_minutes")
    for rule in cfg["rate_limits"]:
        if not isinstance(rule, dict) or not check_port(rule.get("port")):
            errors.append("rate_limits entry with invalid port: %r" % (rule,))
            continue
        if rule.get("proto", "tcp") not in ("tcp", "udp"):
            errors.append("rate limit on port %s has bad proto" % rule["port"])
        if not isinstance(rule.get("per_minute"), int) or rule["per_minute"] < 1:
            errors.append("rate limit on port %s needs a positive per_minute" % rule["port"])
        allowed = cfg["allowed_tcp"] if rule.get("proto", "tcp") == "tcp" else cfg["allowed_udp"]
        if rule["port"] not in allowed:
            warnings.append("rate limit on port %d which is not open, rule will never match" % rule["port"])
    for pat in cfg["watch"]["patterns"]:
        if not isinstance(pat, dict) or not pat.get("regex"):
            errors.append("watch pattern without regex: %r" % (pat,))
            continue
        try:
            re.compile(pat["regex"])
        except re.error as exc:
            errors.append("watch pattern %r does not compile: %s" % (pat.get("name", "?"), exc))
        if not isinstance(pat.get("threshold"), int) or pat["threshold"] < 1:
            errors.append("watch pattern %r needs a positive threshold" % pat.get("name", "?"))
        if not isinstance(pat.get("window_seconds"), (int, float)) or pat["window_seconds"] < 1:
            errors.append("watch pattern %r needs a positive window_seconds" % pat.get("name", "?"))
    if cfg["drop_bogons"] and not cfg["external_interface"]:
        warnings.append("drop_bogons is on but external_interface is empty, bogon rules will match every interface")
    if cfg["drop_bogons"] and not cfg["bogon_networks"]:
        warnings.append("drop_bogons is on but bogon_networks is empty")
    return errors, warnings


def split_v4_v6(networks):
    v4 = [str(n) for n in networks if parse_net(n).version == 4]
    v6 = [str(n) for n in networks if parse_net(n).version == 6]
    return v4, v6


def set_block(name, elements, timeout=None):
    lines = ["    set %s {" % name, "        type ipv4_addr", "        flags interval"]
    if timeout:
        lines[2] = "        flags interval, timeout"
    if elements:
        lines.append("        elements = { %s }" % ", ".join(elements))
    lines.append("    }")
    return lines


def render_nft(cfg):
    trusted4, trusted6 = split_v4_v6(cfg["trusted_networks"])
    blocked4, blocked6 = split_v4_v6(cfg["blocked_networks"])
    bogon4, bogon6 = split_v4_v6(cfg["bogon_networks"])
    log = cfg["logging"]
    lines = ["table inet killsis {"]
    lines += set_block("trusted4", trusted4)
    lines += set_block("blocked4", blocked4)
    lines += set_block("bogons4", bogon4)
    lines += [
        "    set banned4 {",
        "        type ipv4_addr",
        "        flags timeout",
        "    }",
        "    set ssh_hits {",
        "        type ipv4_addr",
        "        flags dynamic, timeout",
        "        timeout 1m",
        "    }",
        "    set scan_hits {",
        "        type ipv4_addr",
        "        flags dynamic, timeout",
        "        timeout %ds" % cfg["port_scan"]["track_timeout_seconds"],
        "    }",
        "    chain input {",
        "        type filter hook input priority 0; policy %s;" % cfg["policies"]["input"],
        "        iif lo accept",
        "        ct state established,related accept",
    ]
    if log["enabled"]:
        lines.append('        ct state invalid limit rate %d/minute log prefix "%s" drop' % (log["rate_per_minute"], log["prefix"]))
    lines.append("        ct state invalid drop")
    if blocked4:
        lines.append("        ip saddr @blocked4 drop")
    if blocked6:
        lines.append("        ip6 saddr { %s } drop" % ", ".join(blocked6))
    lines.append("        ip saddr @banned4 drop")
    if trusted4:
        lines.append("        ip saddr @trusted4 accept")
    if trusted6:
        lines.append("        ip6 saddr { %s } accept" % ", ".join(trusted6))
    if cfg["drop_bogons"] and bogon4:
        iface = cfg["external_interface"]
        match = 'iifname "%s" ' % iface if iface else ""
        lines.append("        %sip saddr @bogons4 drop" % match)
    if cfg["drop_bogons"] and bogon6:
        iface = cfg["external_interface"]
        match = 'iifname "%s" ' % iface if iface else ""
        lines.append("        %sip6 saddr { %s } drop" % (match, ", ".join(bogon6)))
    syn = cfg["syn_flood"]
    lines.append(
        "        tcp flags syn ct state new limit rate over %d/second burst %d packets drop"
        % (syn["rate_per_second"], syn["burst"])
    )
    if cfg["port_scan"]["enabled"]:
        lines += [
            "        tcp flags & (fin|syn|rst|psh|ack|urg) == 0x0 drop",
            "        tcp flags & (fin|syn|rst|ack) == fin|syn|rst|ack drop",
            "        tcp flags & (fin|ack) == fin drop",
            "        ct state new tcp flags syn add @scan_hits { ip saddr limit rate over %d/minute } drop"
            % cfg["port_scan"]["max_new_per_minute"],
        ]
    ssh = cfg["ssh"]
    if ssh.get("port"):
        lines.append(
            "        tcp dport %d ct state new add @ssh_hits { ip saddr limit rate over %d/minute } drop"
            % (ssh["port"], ssh["max_new_per_minute"])
        )
    for rule in cfg["rate_limits"]:
        lines.append(
            "        %s dport %d ct state new limit rate over %d/minute drop"
            % (rule.get("proto", "tcp"), rule["port"], rule["per_minute"])
        )
    icmp_rate = cfg["icmp"]["echo_rate_per_minute"]
    lines += [
        "        icmp type echo-request limit rate over %d/minute drop" % icmp_rate,
        "        icmp type echo-request accept",
        "        icmpv6 type echo-request limit rate over %d/minute drop" % icmp_rate,
        "        icmpv6 type echo-request accept",
    ]
    if cfg["allowed_tcp"]:
        lines.append("        tcp dport { %s } accept" % ", ".join(str(p) for p in cfg["allowed_tcp"]))
    if cfg["allowed_udp"]:
        lines.append("        udp dport { %s } accept" % ", ".join(str(p) for p in cfg["allowed_udp"]))
    for svc in cfg["services"]:
        proto = svc.get("proto", "tcp")
        if svc.get("source"):
            net = parse_net(svc["source"])
            fam = "ip" if net.version == 4 else "ip6"
            lines.append("        %s saddr %s %s dport %d accept" % (fam, net, proto, svc["port"]))
        else:
            lines.append("        %s dport %d accept" % (proto, svc["port"]))
    if log["enabled"]:
        lines.append('        limit rate %d/minute log prefix "%s"' % (log["rate_per_minute"], log["prefix"]))
    lines += [
        "    }",
        "    chain forward {",
        "        type filter hook forward priority 0; policy %s;" % cfg["policies"]["forward"],
        "        ct state established,related accept",
        "    }",
        "    chain output {",
        "        type filter hook output priority 0; policy %s;" % cfg["policies"]["output"],
        "    }",
        "}",
    ]
    return "\n".join(lines) + "\n"


def render_iptables(cfg):
    lines = [
        "*filter",
        ":INPUT %s [0:0]" % cfg["policies"]["input"].upper(),
        ":FORWARD %s [0:0]" % cfg["policies"]["forward"].upper(),
        ":OUTPUT %s [0:0]" % cfg["policies"]["output"].upper(),
        "-A INPUT -i lo -j ACCEPT",
        "-A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT",
        "-A INPUT -m conntrack --ctstate INVALID -j DROP",
    ]
    for net in cfg["blocked_networks"]:
        if parse_net(net).version == 4:
            lines.append("-A INPUT -s %s -j DROP" % net)
    for net in cfg["trusted_networks"]:
        if parse_net(net).version == 4:
            lines.append("-A INPUT -s %s -j ACCEPT" % net)
    if cfg["drop_bogons"]:
        for net in cfg["bogon_networks"]:
            if parse_net(net).version == 4:
                iface = "-i %s " % cfg["external_interface"] if cfg["external_interface"] else ""
                lines.append("-A INPUT %s-s %s -j DROP" % (iface, net))
    syn = cfg["syn_flood"]
    lines.append(
        "-A INPUT -p tcp --syn -m conntrack --ctstate NEW -m limit --limit %d/sec --limit-burst %d -j RETURN"
        % (syn["rate_per_second"], syn["burst"])
    )
    lines.append("-A INPUT -p tcp --syn -m conntrack --ctstate NEW -j DROP")
    if cfg["port_scan"]["enabled"]:
        lines += [
            "-A INPUT -p tcp --tcp-flags ALL NONE -j DROP",
            "-A INPUT -p tcp --tcp-flags ALL ALL -j DROP",
            "-A INPUT -p tcp --tcp-flags FIN,ACK FIN -j DROP",
        ]
    ssh = cfg["ssh"]
    if ssh.get("port"):
        lines += [
            "-A INPUT -p tcp --dport %d -m conntrack --ctstate NEW -m recent --set --name killsis_ssh" % ssh["port"],
            "-A INPUT -p tcp --dport %d -m conntrack --ctstate NEW -m recent --update --seconds 60 --hitcount %d --name killsis_ssh -j DROP"
            % (ssh["port"], ssh["max_new_per_minute"] + 1),
        ]
    for rule in cfg["rate_limits"]:
        lines += [
            "-A INPUT -p %s --dport %d -m conntrack --ctstate NEW -m limit --limit %d/min -j RETURN"
            % (rule.get("proto", "tcp"), rule["port"], rule["per_minute"]),
            "-A INPUT -p %s --dport %d -m conntrack --ctstate NEW -j DROP" % (rule.get("proto", "tcp"), rule["port"]),
        ]
    lines += [
        "-A INPUT -p icmp --icmp-type echo-request -m limit --limit %d/min -j ACCEPT" % cfg["icmp"]["echo_rate_per_minute"],
        "-A INPUT -p icmp --icmp-type echo-request -j DROP",
    ]
    for port in cfg["allowed_tcp"]:
        lines.append("-A INPUT -p tcp --dport %d -j ACCEPT" % port)
    for port in cfg["allowed_udp"]:
        lines.append("-A INPUT -p udp --dport %d -j ACCEPT" % port)
    for svc in cfg["services"]:
        src = "-s %s " % svc["source"] if svc.get("source") and parse_net(svc["source"]).version == 4 else ""
        lines.append("-A INPUT %s-p %s --dport %d -j ACCEPT" % (src, svc.get("proto", "tcp"), svc["port"]))
    if cfg["logging"]["enabled"]:
        lines.append(
            '-A INPUT -m limit --limit %d/min -j LOG --log-prefix "%s"'
            % (cfg["logging"]["rate_per_minute"], cfg["logging"]["prefix"])
        )
    lines.append("COMMIT")
    return "\n".join(lines) + "\n"


def pick_backend(cfg):
    if cfg["backend"] != "auto":
        return cfg["backend"]
    if shutil.which("nft"):
        return "nftables"
    if shutil.which("iptables"):
        return "iptables"
    return "nftables"


def render(cfg):
    backend = pick_backend(cfg)
    return backend, render_nft(cfg) if backend == "nftables" else render_iptables(cfg)


def is_whitelisted(cfg, ip):
    addr = ipaddress.ip_address(ip)
    for value in cfg["trusted_networks"]:
        net = parse_net(value)
        if addr.version == net.version and addr in net:
            return True
    return addr.is_loopback


class BanStore:
    def __init__(self, cfg, path=None):
        self.cfg = cfg
        self.path = path or cfg["ban"]["state_file"]
        self.data = {}
        if os.path.exists(self.path):
            with open(self.path) as fh:
                self.data = json.load(fh)

    def save(self):
        tmp = self.path + ".tmp"
        with open(tmp, "w") as fh:
            json.dump(self.data, fh, indent=2, sort_keys=True)
        os.replace(tmp, self.path)

    def ban(self, ip, reason="", now=None):
        now = time.time() if now is None else now
        ipaddress.ip_address(ip)
        if is_whitelisted(self.cfg, ip):
            raise ValueError("%s is whitelisted, refusing to ban it" % ip)
        entry = self.data.get(ip, {"count": 0})
        entry["count"] += 1
        minutes = self.cfg["ban"]["base_minutes"] * (self.cfg["ban"]["multiplier"] ** (entry["count"] - 1))
        minutes = min(minutes, self.cfg["ban"]["max_minutes"])
        entry["banned_at"] = now
        entry["until"] = now + minutes * 60
        entry["reason"] = reason
        self.data[ip] = entry
        self.save()
        return minutes, entry

    def unban(self, ip):
        ipaddress.ip_address(ip)
        existed = self.data.pop(ip, None) is not None
        if existed:
            self.save()
        return existed

    def active(self, now=None):
        now = time.time() if now is None else now
        return {ip: e for ip, e in self.data.items() if e.get("until", 0) > now}


def nft_set_change(action, ip, minutes=None):
    if action == "add":
        cmd = ["nft", "add", "element", "inet", "killsis", "banned4", "{ %s timeout %dm }" % (ip, minutes)]
    else:
        cmd = ["nft", "delete", "element", "inet", "killsis", "banned4", "{ %s }" % ip]
    return subprocess.run(cmd, capture_output=True, text=True)


def extract_ip(line, match):
    if match and "ip" in match.re.groupindex and match.group("ip"):
        return match.group("ip")
    found = IP_RE.search(line)
    return found.group(0) if found else None


class Watcher:
    def __init__(self, cfg, store):
        self.cfg = cfg
        self.store = store
        self.patterns = []
        for pat in cfg["watch"]["patterns"]:
            self.patterns.append((pat, re.compile(pat["regex"])))
        self.hits = {}

    def feed(self, line, now=None):
        now = time.time() if now is None else now
        banned = []
        for pat, regex in self.patterns:
            match = regex.search(line)
            if not match:
                continue
            ip = extract_ip(line, match)
            if not ip:
                continue
            try:
                ipaddress.ip_address(ip)
            except ValueError:
                continue
            if is_whitelisted(self.cfg, ip):
                continue
            key = (pat.get("name", "pattern"), ip)
            stamps = [t for t in self.hits.get(key, []) if now - t <= pat["window_seconds"]]
            stamps.append(now)
            self.hits[key] = stamps
            if len(stamps) >= pat["threshold"]:
                self.hits[key] = []
                minutes, _ = self.store.ban(ip, reason=pat.get("name", "watch"), now=now)
                banned.append((ip, minutes, pat.get("name", "watch")))
        return banned


def load_or_die(path):
    try:
        cfg, raw = load_config(path)
    except FileNotFoundError:
        sys.exit("config not found: %s" % path)
    except (ValueError, json.JSONDecodeError) as exc:
        sys.exit("config is broken: %s" % exc)
    errors, warnings = validate(cfg, raw)
    for warning in warnings:
        print("warning: %s" % warning, file=sys.stderr)
    if errors:
        for error in errors:
            print("error: %s" % error, file=sys.stderr)
        sys.exit(1)
    return cfg


def cmd_check(args):
    cfg = load_or_die(args.config)
    backend, ruleset = render(cfg)
    print("config ok, backend: %s" % backend)
    print(ruleset, end="")
    return 0


def cmd_apply(args):
    cfg = load_or_die(args.config)
    backend, ruleset = render(cfg)
    dry = cfg["dry_run"] and not args.force_apply
    if args.out:
        with open(args.out, "w") as fh:
            fh.write(ruleset)
        print("ruleset written to %s" % args.out)
    if dry:
        print("dry-run, nothing applied. ruleset for %s:" % backend)
        print(ruleset, end="")
        return 0
    if os.geteuid() != 0:
        sys.exit("applying rules needs root, re-run with sudo")
    store = BanStore(cfg)
    if backend == "nftables":
        proc = subprocess.run(["nft", "-f", "-"], input=ruleset, capture_output=True, text=True)
    else:
        proc = subprocess.run(["iptables-restore"], input=ruleset, capture_output=True, text=True)
    if proc.returncode != 0:
        sys.exit("failed to apply ruleset:\n%s" % proc.stderr.strip())
    now = time.time()
    for ip, entry in store.active(now).items():
        left = max(1, int((entry["until"] - now) / 60))
        if backend == "nftables" and ipaddress.ip_address(ip).version == 4:
            nft_set_change("add", ip, left)
    print("applied %s ruleset" % backend)
    return 0


def cmd_status(args):
    cfg = load_or_die(args.config)
    store = BanStore(cfg)
    active = store.active()
    print("active bans: %d" % len(active))
    for ip, entry in sorted(active.items()):
        left = int((entry["until"] - time.time()) / 60)
        print("  %s  %d min left  strikes=%d  %s" % (ip, left, entry["count"], entry.get("reason", "")))
    if not shutil.which("nft"):
        print("nft binary not found, cannot read live ruleset")
        return 0
    proc = subprocess.run(["nft", "list", "table", "inet", "killsis"], capture_output=True, text=True)
    if proc.returncode != 0:
        print("killsis table is not loaded (or no permission to read it)")
        return 0
    rule_lines = [l for l in proc.stdout.splitlines() if l.strip() and not l.strip().endswith("{")]
    print("killsis table loaded, %d lines in ruleset" % len(rule_lines))
    return 0


def cmd_flush(args):
    cfg = load_or_die(args.config)
    if cfg["dry_run"] and not args.force_apply:
        print("dry-run is on, would remove the killsis table and nothing else")
        return 0
    if not args.yes:
        sys.exit("flush removes the killsis table, pass --yes if you mean it")
    if os.geteuid() != 0:
        sys.exit("flushing needs root, re-run with sudo")
    proc = subprocess.run(["nft", "delete", "table", "inet", "killsis"], capture_output=True, text=True)
    if proc.returncode != 0:
        sys.exit("flush failed:\n%s" % proc.stderr.strip())
    print("killsis table removed")
    return 0


def cmd_ban(args):
    cfg = load_or_die(args.config)
    store = BanStore(cfg)
    try:
        minutes, entry = store.ban(args.ip, reason=args.reason)
    except ValueError as exc:
        sys.exit(str(exc))
    print("banned %s for %d minutes (strike %d)" % (args.ip, minutes, entry["count"]))
    if not cfg["dry_run"] and shutil.which("nft") and ipaddress.ip_address(args.ip).version == 4:
        proc = nft_set_change("add", args.ip, minutes)
        if proc.returncode != 0:
            print("saved in state file, but live set update failed: %s" % proc.stderr.strip(), file=sys.stderr)
    return 0


def cmd_unban(args):
    cfg = load_or_die(args.config)
    store = BanStore(cfg)
    try:
        existed = store.unban(args.ip)
    except ValueError:
        sys.exit("not a valid IP: %s" % args.ip)
    print("unbanned %s" % args.ip if existed else "%s was not in the ban list" % args.ip)
    if not cfg["dry_run"] and shutil.which("nft") and ipaddress.ip_address(args.ip).version == 4:
        nft_set_change("delete", args.ip)
    return 0


def cmd_watch(args):
    cfg = load_or_die(args.config)
    log_file = args.log_file or cfg["watch"]["log_file"]
    store = BanStore(cfg)
    watcher = Watcher(cfg, store)
    if not cfg["watch"]["patterns"]:
        sys.exit("no watch patterns in config, nothing to do")

    def handle(line):
        for ip, minutes, name in watcher.feed(line):
            print("banned %s for %d minutes (%s)" % (ip, minutes, name), flush=True)
            if not cfg["dry_run"] and shutil.which("nft") and ipaddress.ip_address(ip).version == 4:
                nft_set_change("add", ip, minutes)

    try:
        fh = open(log_file)
    except FileNotFoundError:
        sys.exit("log file not found: %s" % log_file)
    with fh:
        if args.follow:
            fh.seek(0, os.SEEK_END)
            print("watching %s, ctrl-c to stop" % log_file)
            try:
                while True:
                    line = fh.readline()
                    if line:
                        handle(line)
                    else:
                        time.sleep(0.5)
            except KeyboardInterrupt:
                print("stopped")
        else:
            for line in fh:
                handle(line)
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(prog="killsis-firewall")
    parser.add_argument("--config", default=os.environ.get("KILLSIS_FIREWALL_CONFIG", "config.json"))
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("check")
    p = sub.add_parser("apply")
    p.add_argument("--out", help="also write the rendered ruleset to this file")
    p.add_argument("--force-apply", action="store_true", help="apply even if dry_run is on in config")
    sub.add_parser("status")
    p = sub.add_parser("flush")
    p.add_argument("--yes", action="store_true")
    p.add_argument("--force-apply", action="store_true")
    p = sub.add_parser("ban")
    p.add_argument("ip")
    p.add_argument("--reason", default="manual")
    p = sub.add_parser("unban")
    p.add_argument("ip")
    p = sub.add_parser("watch")
    p.add_argument("--log-file")
    p.add_argument("--follow", action="store_true", help="keep tailing instead of reading once and exiting")
    args = parser.parse_args(argv)
    handlers = {
        "check": cmd_check,
        "apply": cmd_apply,
        "status": cmd_status,
        "flush": cmd_flush,
        "ban": cmd_ban,
        "unban": cmd_unban,
        "watch": cmd_watch,
    }
    return handlers[args.command](args)


if __name__ == "__main__":
    sys.exit(main())
