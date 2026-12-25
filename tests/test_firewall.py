import copy
import json
import os
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import firewall

ROOT = os.path.join(os.path.dirname(__file__), "..")


def example_cfg():
    cfg, raw = firewall.load_config(os.path.join(ROOT, "config.example.json"))
    return cfg, raw


def test_example_config_is_valid():
    cfg, raw = example_cfg()
    errors, warnings = firewall.validate(cfg, raw)
    assert errors == [], errors
    assert warnings == [], warnings


def test_bad_values_are_caught():
    cfg, _ = example_cfg()
    bad = copy.deepcopy(cfg)
    bad["allowed_tcp"] = [0, 70000, "ssh"]
    bad["trusted_networks"] = ["999.1.1.0/24"]
    bad["policies"]["input"] = "reject"
    bad["ssh"]["max_new_per_minute"] = 0
    bad["watch"]["patterns"] = [{"name": "x", "regex": "(", "threshold": 0, "window_seconds": 60}]
    errors, _ = firewall.validate(bad)
    joined = "\n".join(errors)
    assert "invalid port" in joined
    assert "invalid network" in joined
    assert "policy for input" in joined
    assert "ssh.max_new_per_minute" in joined
    assert "does not compile" in joined


def test_overlap_and_lockout_warnings():
    cfg, _ = example_cfg()
    cfg["blocked_networks"] = ["192.168.1.128/25"]
    cfg["allowed_tcp"] = [80, 443]
    errors, warnings = firewall.validate(cfg)
    assert errors == []
    assert any("overlaps" in w for w in warnings)
    assert any("lock yourself out" in w for w in warnings)


def test_nft_ruleset_has_the_important_rules():
    cfg, _ = example_cfg()
    rules = firewall.render_nft(cfg)
    for needle in (
        "table inet killsis",
        "policy drop;",
        "ct state established,related accept",
        "ct state invalid drop",
        "ip saddr @banned4 drop",
        "ip saddr @trusted4 accept",
        'iifname "eth0" ip saddr @bogons4 drop',
        "tcp flags syn ct state new limit rate over 25/second burst 50 packets drop",
        "add @scan_hits",
        "tcp dport 22 ct state new add @ssh_hits",
        "icmp type echo-request limit rate over 60/minute drop",
        "tcp dport { 22, 80, 443 } accept",
        "udp dport { 53 } accept",
        "ip saddr 192.168.1.0/24 tcp dport 3306 accept",
        'log prefix "killsis-drop: "',
    ):
        assert needle in rules, needle


def test_iptables_fallback_renders():
    cfg, _ = example_cfg()
    rules = firewall.render_iptables(cfg)
    assert rules.startswith("*filter")
    assert ":INPUT DROP" in rules
    assert "--dport 22" in rules
    assert "killsis_ssh" in rules
    assert rules.rstrip().endswith("COMMIT")


def test_ban_escalation_and_whitelist():
    cfg, _ = example_cfg()
    with tempfile.TemporaryDirectory() as tmp:
        store = firewall.BanStore(cfg, path=os.path.join(tmp, "bans.json"))
        minutes, entry = store.ban("203.0.113.9", now=1000)
        assert minutes == 15 and entry["count"] == 1
        minutes, entry = store.ban("203.0.113.9", now=2000)
        assert minutes == 60 and entry["count"] == 2
        minutes, _ = store.ban("203.0.113.9", now=3000)
        assert minutes == 240
        assert "203.0.113.9" in store.active(now=3000)
        assert store.active(now=3000 + 241 * 60) == {}
        assert store.unban("203.0.113.9") is True
        assert store.unban("203.0.113.9") is False
        try:
            store.ban("192.168.1.50")
            raise AssertionError("whitelisted ip got banned")
        except ValueError:
            pass
        reloaded = firewall.BanStore(cfg, path=os.path.join(tmp, "bans.json"))
        assert reloaded.data == {}


def test_ban_cap():
    cfg, _ = example_cfg()
    cfg["ban"]["max_minutes"] = 100
    with tempfile.TemporaryDirectory() as tmp:
        store = firewall.BanStore(cfg, path=os.path.join(tmp, "bans.json"))
        for i in range(5):
            minutes, _ = store.ban("198.51.100.7", now=1000 + i)
        assert minutes == 100


def test_watcher_bans_after_threshold():
    cfg, _ = example_cfg()
    with tempfile.TemporaryDirectory() as tmp:
        store = firewall.BanStore(cfg, path=os.path.join(tmp, "bans.json"))
        watcher = firewall.Watcher(cfg, store)
        line = "Dec 26 01:00:00 srv sshd[123]: Failed password for root from 203.0.113.66 port 51000 ssh2"
        for i in range(4):
            assert watcher.feed(line, now=1000 + i) == []
        banned = watcher.feed(line, now=1005)
        assert banned == [("203.0.113.66", 15, "ssh-auth-failure")]
        assert "203.0.113.66" in store.active(now=1006)


def test_watcher_ignores_whitelist_and_old_hits():
    cfg, _ = example_cfg()
    with tempfile.TemporaryDirectory() as tmp:
        store = firewall.BanStore(cfg, path=os.path.join(tmp, "bans.json"))
        watcher = firewall.Watcher(cfg, store)
        local = "Failed password for admin from 192.168.1.20 port 51000 ssh2"
        for i in range(10):
            assert watcher.feed(local, now=1000 + i) == []
        remote = "Failed password for admin from 203.0.113.99 port 51000 ssh2"
        for i in range(4):
            watcher.feed(remote, now=1000 + i)
        assert watcher.feed(remote, now=1000 + 10000) == []
        assert store.active(now=20000) == {}


def test_state_file_is_plain_json():
    cfg, _ = example_cfg()
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "bans.json")
        store = firewall.BanStore(cfg, path=path)
        store.ban("203.0.113.1", reason="test", now=5000)
        data = json.load(open(path))
        assert data["203.0.113.1"]["reason"] == "test"


if __name__ == "__main__":
    tests = [(name, fn) for name, fn in sorted(globals().items()) if name.startswith("test_")]
    failed = 0
    for name, fn in tests:
        try:
            fn()
            print("ok   %s" % name)
        except Exception as exc:
            failed += 1
            print("FAIL %s: %s" % (name, exc))
    print("%d/%d passed" % (len(tests) - failed, len(tests)))
    sys.exit(1 if failed else 0)
