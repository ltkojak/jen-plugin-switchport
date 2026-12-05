#!/usr/bin/env python3
"""
tools/test_plugin.py — the plugin's own unit checks, run by CI after
tools/verify.py. Loads plugin.py with importlib against a stub `jen`
package and fake Flask/flask_login modules so nothing here needs Jen, a
database, or a network. Fixture walk texts below are SYNTHESISED from
the verified MIB syntax (BRIDGE-MIB, Q-BRIDGE-MIB, IF-MIB — see
plugin.py's own module docstring for the exact OIDs and sources), not
pasted from a real switch — no real Cisco/HP walk was available when
this was written; the OID-index math is what's actually under test and
is unaffected by which vendor produced it, since the walk output
FORMAT itself is net-snmp's own client-side formatting, not the
switch's.

Run: `python3 tools/test_plugin.py` (exit 1 on the first failing check).
"""

import functools
import importlib.util
import os
import pathlib
import sys
import types

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _stub_modules():
    """Enough of flask / flask_login for plugin.py to import."""
    flask = types.ModuleType("flask")

    class Blueprint:
        def __init__(self, *a, **k):
            pass

        def route(self, *a, **k):
            def deco(fn):
                return fn

            return deco

        def add_url_rule(self, *a, **k):
            pass

    flask.Blueprint = Blueprint
    for name in ("flash", "jsonify", "make_response", "redirect", "render_template", "url_for"):
        setattr(flask, name, lambda *a, **k: None)
    flask.request = None
    sys.modules["flask"] = flask
    fl = types.ModuleType("flask_login")
    fl.current_user = types.SimpleNamespace(username="tester", all_subnets=True, role="admin")
    fl.login_required = lambda fn: fn
    sys.modules["flask_login"] = fl

    # plugin.py imports `require_write` / `is_admin_or_above` / `in_placeholders` from jen.plugin_api at the top (a
    # decorator has to exist when the route is defined). The three names are put on whatever `jen.plugin_api` module is
    # current (the later checks swap in narrower stubs and then load_plugin() again), bound to THIS load's
    # flask_login. The gate is Jen's real one in shape (jen/services/plugin_helpers.py::require_write): an admin
    # passes, a JSON or /api/ request gets a 403 body, anything else a flash and a redirect; what it did is recorded
    # in GATE_CALLS so a check can see that a refusal flashed.
    api = sys.modules.get("jen.plugin_api")
    if api is None:
        api = types.ModuleType("jen.plugin_api")
        jen_pkg = sys.modules.get("jen") or types.ModuleType("jen")
        jen_pkg.plugin_api = api
        sys.modules["jen"] = jen_pkg
        sys.modules["jen.plugin_api"] = api

    def is_admin_or_above():
        return fl.current_user.role in ("superadmin", "admin")

    def require_write(message="Viewers can look at this but not change it.", redirect_endpoint="dashboard.dashboard"):
        def deco(fn):
            @functools.wraps(fn)
            def wrapped(*args, **kwargs):
                if is_admin_or_above():
                    return fn(*args, **kwargs)
                req = flask.request
                if req is not None and (req.is_json or req.path.startswith("/api/")):
                    GATE_CALLS.append(("json", message))
                    return ({"error": message}, 403)
                GATE_CALLS.append(("flash", message))
                return ("gate-redirect", redirect_endpoint)

            return wrapped

        return deco

    api.is_admin_or_above = is_admin_or_above
    api.require_write = require_write
    api.in_placeholders = lambda values: ",".join(["%s"] * len(list(values))) if list(values) else "NULL"


class _FakeApp:
    def register_blueprint(self, bp):
        pass


def _stub_jen_plugin_api():
    """A stub `jen.plugin_api` sufficient for register(app) to run end to end, enforcing the SAME two
    rules Jen's real one does: an alert type id must start with '<plugin_id>_', and a periodic job may
    not run more often than PERIODIC_MIN_MINUTES (5). A plugin that breaks either raises at register()
    in Jen, is swallowed by its per-plugin error handling, and never loads - the way watchdog 1.0.0 and
    dns-sync 1.0.0 shipped dead (Q89). Returns the registered calls."""
    calls = {"alert_types": [], "periodic": [], "row_actions": [], "search": [], "investigation": []}

    # Jen's own tests (tests/test_q57_quickwins.py, tests/test_icons.py) hold every alert type to these two
    # lists: a default template must open with one of the four standard glyphs, and the icon must be one the
    # dashboard's alert whitelist knows. 1.0.1 used a glyph and an icon outside them and failed Jen's CI.
    glyphs = ("\U0001f6a8", "\u26a0\ufe0f", "\u2705", "\u2139\ufe0f")
    icons = (
        "clock", "trash", "badge-question-mark", "pin", "info", "circle-check", "chart-bar", "siren", "lock",
        "clipboard-list", "triangle-alert", "circle-x", "plus", "zap", "bell", "trending-up",
    )  # fmt: skip

    def register_alert_type(plugin_id, type_id, **kwargs):
        prefix = f"{plugin_id}_"
        if not type_id.startswith(prefix):
            raise ValueError(f"type_id {type_id!r} must start with {prefix!r}")
        lead = kwargs.get("default_template", "").split(" ", 1)[0]
        if lead not in glyphs:
            raise ValueError(f"default_template must open with a standard glyph, got {lead!r}")
        if kwargs.get("icon") not in icons:
            raise ValueError(f"icon {kwargs.get('icon')!r} is not in the dashboard alert-icon whitelist")
        calls["alert_types"].append(type_id)

    def register_periodic(plugin_id, name, fn, every_minutes):
        if every_minutes < 5:
            raise ValueError("every_minutes must be at least 5")
        calls["periodic"].append((plugin_id, name, every_minutes))

    jen_pkg = types.ModuleType("jen")
    plugin_api = types.ModuleType("jen.plugin_api")
    plugin_api.register_alert_type = register_alert_type
    plugin_api.register_periodic = register_periodic
    plugin_api.register_row_action = lambda *a, **k: calls["row_actions"].append(a)
    plugin_api.register_search_provider = lambda *a, **k: calls["search"].append(a)
    plugin_api.register_investigation_provider = lambda *a, **k: calls["investigation"].append((a, k))
    plugin_api.api_key_required = lambda write=False: lambda fn: fn

    def normalize_mac(raw):
        import re as _re

        if not isinstance(raw, str) or not raw.strip():
            return None
        cleaned = _re.sub(r"[^0-9a-fA-F]", "", raw).lower()
        if len(cleaned) != 12:
            return None
        mac = ":".join(cleaned[i : i + 2] for i in range(0, 12, 2))
        return mac if _re.match(r"^([0-9a-f]{2}:){5}[0-9a-f]{2}$", mac) else None

    plugin_api.normalize_mac = normalize_mac
    plugin_api.like_pattern = lambda text: (
        "%" + str(text).replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
    )
    jen_pkg.plugin_api = plugin_api
    sys.modules["jen"] = jen_pkg
    sys.modules["jen.plugin_api"] = plugin_api
    return calls


def load_plugin():
    _stub_modules()
    spec = importlib.util.spec_from_file_location("switchport_plugin", os.path.join(ROOT, "plugin.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


failures = []
GATE_CALLS = []  # what the stub require_write refused, and how: ("flash", message) or ("json", message)


def check(cond, msg):
    if cond:
        print(f"ok    {msg}")
    else:
        failures.append(msg)
        print(f"FAIL  {msg}")


# ── Synthesised fixture walk texts (see module docstring for why) ──────────────

# "Cisco-style" — BRIDGE-MIB dot1dTpFdbPort, one VLAN's view via community@vlan
# indexing. MAC 00:1a:2b:3c:4d:5e -> decimal subids 0.26.43.60.77.94 (port 12);
# MAC aa:bb:cc:dd:ee:ff -> subids 170.187.204.221.238.255 (port 13).
CISCO_BRIDGE_FDB_WALK = """\
.1.3.6.1.2.1.17.4.3.1.2.0.26.43.60.77.94 = INTEGER: 12
.1.3.6.1.2.1.17.4.3.1.2.170.187.204.221.238.255 = INTEGER: 13
"""

# "HP-style" — Q-BRIDGE-MIB dot1qTpFdbPort, one walk covering every VLAN.
# VLAN 10, MAC 00:1a:2b:3c:4d:5e -> subids 10.0.26.43.60.77.94 (port 5);
# VLAN 20, MAC 11:22:33:44:55:66 -> subids 20.17.34.51.68.85.102 (port 7).
HP_QBRIDGE_FDB_WALK = """\
.1.3.6.1.2.1.17.7.1.2.2.1.2.10.0.26.43.60.77.94 = INTEGER: 5
.1.3.6.1.2.1.17.7.1.2.2.1.2.20.17.34.51.68.85.102 = INTEGER: 7

No Such Object available on this agent at this OID
"""

BASE_PORT_IFINDEX_WALK = """\
.1.3.6.1.2.1.17.1.4.1.2.12 = INTEGER: 10112
.1.3.6.1.2.1.17.1.4.1.2.13 = INTEGER: 10113
.1.3.6.1.2.1.17.1.4.1.2.5 = INTEGER: 10105
.1.3.6.1.2.1.17.1.4.1.2.7 = INTEGER: 10107
"""

IF_NAME_WALK = """\
.1.3.6.1.2.1.31.1.1.1.1.10112 = STRING: "Gi1/0/12"
.1.3.6.1.2.1.31.1.1.1.1.10113 = STRING: "Gi1/0/13"
"""

IF_ALIAS_WALK = """\
.1.3.6.1.2.1.31.1.1.1.18.10112 = STRING: "Desk 12"
.1.3.6.1.2.1.31.1.1.1.18.10113 = STRING: ""
"""


def main():
    p = load_plugin()

    # ── walk-line parsing ─────────────────────────────────────────────────────
    check(
        p.parse_walk_line(".1.3.6.1.2.1.17.4.3.1.2.0.26.43.60.77.94 = INTEGER: 12")
        == ("1.3.6.1.2.1.17.4.3.1.2.0.26.43.60.77.94", "12"),
        "parse_walk_line: a well-formed INTEGER line, leading dot stripped",
    )
    check(
        p.parse_walk_line('.1.3.6.1.2.1.31.1.1.1.1.10112 = STRING: "Gi1/0/12"')
        == ("1.3.6.1.2.1.31.1.1.1.1.10112", "Gi1/0/12"),
        "parse_walk_line: a STRING line has its surrounding quotes stripped",
    )
    check(
        p.parse_walk_line("No Such Object available on this agent at this OID") is None,
        "parse_walk_line: an SNMP error line is refused, not misparsed",
    )
    check(p.parse_walk_line("") is None, "parse_walk_line: a blank line is refused")
    check(p.parse_walk_line("   ") is None, "parse_walk_line: a whitespace-only line is refused")

    # ── OID-index MAC decoding ────────────────────────────────────────────────
    check(
        p.decode_mac_from_subids(["0", "26", "43", "60", "77", "94"]) == "00:1a:2b:3c:4d:5e",
        "decode_mac_from_subids: decimal sub-ids decode to lower-case hex MAC",
    )
    check(
        p.decode_mac_from_subids(["170", "187", "204", "221", "238", "255"]) == "aa:bb:cc:dd:ee:ff",
        "decode_mac_from_subids: values needing two hex digits pad correctly",
    )

    # ── the pure walk parsers (Cisco/BRIDGE-MIB and HP/Q-BRIDGE-MIB fixtures) ──
    bridge_fdb = p.parse_bridge_fdb(CISCO_BRIDGE_FDB_WALK)
    check(
        bridge_fdb == {"00:1a:2b:3c:4d:5e": 12, "aa:bb:cc:dd:ee:ff": 13},
        f"parse_bridge_fdb: Cisco-style BRIDGE-MIB walk decodes both entries (got {bridge_fdb})",
    )
    qbridge_fdb = p.parse_qbridge_fdb(HP_QBRIDGE_FDB_WALK)
    check(
        qbridge_fdb == {"00:1a:2b:3c:4d:5e": (10, 5), "11:22:33:44:55:66": (20, 7)},
        f"parse_qbridge_fdb: HP-style Q-BRIDGE-MIB walk decodes vlan+port, skips the error line (got {qbridge_fdb})",
    )
    port_to_ifindex = p.parse_base_port_ifindex(BASE_PORT_IFINDEX_WALK)
    check(
        port_to_ifindex == {12: 10112, 13: 10113, 5: 10105, 7: 10107},
        f"parse_base_port_ifindex: bridge port -> ifIndex, both cast to int (got {port_to_ifindex})",
    )
    ifnames = p.parse_single_index_walk(IF_NAME_WALK, p.OID_IF_NAME)
    check(
        ifnames == {10112: "Gi1/0/12", 10113: "Gi1/0/13"},
        f"parse_single_index_walk: ifName walk (got {ifnames})",
    )
    ifaliases = p.parse_single_index_walk(IF_ALIAS_WALK, p.OID_IF_ALIAS)
    check(
        ifaliases == {10112: "Desk 12", 10113: ""},
        f"parse_single_index_walk: ifAlias walk, an empty alias is a valid empty string not a drop (got {ifaliases})",
    )

    # ── resolving bridge ports to ifindex ────────────────────────────────────
    resolved = p.resolve_bridge_ports(bridge_fdb, port_to_ifindex, vlan=10)
    check(
        resolved == {"00:1a:2b:3c:4d:5e": (10112, 10), "aa:bb:cc:dd:ee:ff": (10113, 10)},
        f"resolve_bridge_ports: vlan fixed for the whole walk, ifindex resolved (got {resolved})",
    )
    resolved_q = p.resolve_qbridge_ports(qbridge_fdb, port_to_ifindex)
    check(
        resolved_q == {"00:1a:2b:3c:4d:5e": (10105, 10), "11:22:33:44:55:66": (10107, 20)},
        f"resolve_qbridge_ports: each mac keeps its own walked vlan (got {resolved_q})",
    )
    no_ifindex = p.resolve_bridge_ports({"00:11:22:33:44:55": 99}, {}, vlan=1)
    check(no_ifindex == {}, "resolve_bridge_ports: a port with no known ifindex mapping is dropped, not guessed")

    # ── VLAN list parsing ─────────────────────────────────────────────────────
    check(p.parse_vlan_list("10,20,30") == [10, 20, 30], "parse_vlan_list: a clean comma-separated list")
    check(
        p.parse_vlan_list(" 10 , 20 ,, 30 ") == [10, 20, 30], "parse_vlan_list: whitespace and empty entries tolerated"
    )
    check(p.parse_vlan_list("") == [], "parse_vlan_list: an empty string is an empty list, not an error")
    check(p.parse_vlan_list("10,abc,30") == [10, 30], "parse_vlan_list: a non-numeric entry is skipped, not raised on")

    # ── the uplink heuristic ──────────────────────────────────────────────────
    many_macs = {f"mac{i}": (100, 1) for i in range(9)}  # 9 MACs on ifindex 100
    counts = p.mac_counts_by_ifindex(many_macs)
    check(counts == {100: 9}, f"mac_counts_by_ifindex: counts per ifindex (got {counts})")
    check(
        p.auto_uplinks({100: 9, 200: 8, 300: 1}) == {100},
        "auto_uplinks: strictly more than the threshold (8) is an uplink, exactly 8 is not",
    )
    located = p.located_macs(many_macs, auto_uplink_ifindexes={100})
    check(located == {}, "located_macs: every mac behind an auto-detected uplink is excluded")
    pinned_not_uplink = p.located_macs(many_macs, auto_uplink_ifindexes={100}, manual_non_uplinks={100})
    check(
        pinned_not_uplink == many_macs,
        "located_macs: a manual 'not an uplink' pin overrides the auto heuristic even past the threshold",
    )
    small = {"macA": (200, 1)}
    pinned_uplink = p.located_macs(small, auto_uplink_ifindexes=set(), manual_uplinks={200})
    check(pinned_uplink == {}, "located_macs: a manual uplink pin excludes even a port under the count threshold")

    # ── move detection ────────────────────────────────────────────────────────
    moves = p.detect_moves(old_positions={"aa:bb:cc:dd:ee:ff": (1, 12)}, new_positions={"aa:bb:cc:dd:ee:ff": (2, 7)})
    check(
        moves == [("aa:bb:cc:dd:ee:ff", (1, 12), (2, 7))],
        f"detect_moves: a genuine switch+port change is reported (got {moves})",
    )
    no_move = p.detect_moves(old_positions={"aa:bb:cc:dd:ee:ff": (1, 12)}, new_positions={"aa:bb:cc:dd:ee:ff": (1, 12)})
    check(no_move == [], "detect_moves: an unchanged position is not a move")
    new_mac = p.detect_moves(old_positions={}, new_positions={"aa:bb:cc:dd:ee:ff": (1, 12)})
    check(new_mac == [], "detect_moves: a mac never seen before is not a move")

    # ── MAC normalisation ────────────────────────────────────────────────────
    _stub_jen_plugin_api()
    check(p._normalize_mac("AA:BB:CC:DD:EE:FF") == "aa:bb:cc:dd:ee:ff", "_normalize_mac: uppercase colon form")
    check(p._normalize_mac("aabbccddeeff") == "aa:bb:cc:dd:ee:ff", "_normalize_mac: bare hex form")
    check(p._normalize_mac("not-a-mac") == "", "_normalize_mac: garbage is refused, not raised")

    # ── write gate — viewers can look at Switch Ports but not change it ─────
    p.current_user.role = "viewer"
    check(p.is_admin_or_above() is False, "a viewer is not admin")
    for fn, args in (
        (p.add_switch, ()),
        (p.toggle_switch, (1,)),
        (p.delete_switch, (1,)),
        (p.set_uplink, (1, 12)),
    ):
        GATE_CALLS.clear()
        try:
            answer = fn(*args)
            gated = True
        except Exception:
            answer, gated = None, False
        check(
            gated and answer == ("gate-redirect", "switchport.index") and GATE_CALLS == [("flash", p._VIEWER_MESSAGE)],
            f"{fn.__name__} refuses a viewer before touching the request (plugin_api.require_write: flash + redirect)",
        )
    p.current_user.role = "admin"
    check(p.is_admin_or_above() is True, "admin role restored for the rest of the run")

    # ── 1.0.1: the uplink heuristic's result is visible ───────────────────────
    check(p.port_is_uplink(None, 9) is True, "port_is_uplink: unpinned and over the threshold is an uplink")
    check(p.port_is_uplink(None, 8) is False, "port_is_uplink: exactly the threshold is not")
    check(p.port_is_uplink(1, 0) is True, "port_is_uplink: a manual uplink pin wins under the threshold")
    check(p.port_is_uplink(0, 40) is False, "port_is_uplink: a manual 'not an uplink' pin wins over the threshold")
    check(p.port_is_uplink(None, None) is False, "port_is_uplink: a port with no count yet is not an uplink")

    # ── 1.0.1: the host of a switch becomes an snmpbulkwalk argument ─────────
    for good in ("10.0.0.2", "core-sw.lan", "sw1", "a.b-c.d"):
        check(p.valid_switch_host(good) is True, f"valid_switch_host: {good!r} is accepted")
    for bad in ("", "-v3", "--help", "-Cr10", "a b", "10.0.0.2;reboot", "sw$1", "sw_1 ", "x" * 256, ".lan", "lan-"):
        check(p.valid_switch_host(bad) is False, f"valid_switch_host: {bad[:20]!r} is refused")

    # ── 1.0.1: a switch belongs to the subnet its address is in ──────────────
    smap = {1: {"cidr": "10.1.0.0/24"}, 2: {"cidr": "10.2.0.0/24"}}
    check(p.derive_subnet_id("10.2.0.9", smap) == 2, "derive_subnet_id: an address in subnet 2")
    check(p.derive_subnet_id("172.16.0.1", smap) is None, "derive_subnet_id: an address in no subnet is None")
    check(p.derive_subnet_id("core-sw.lan", smap) is None, "derive_subnet_id: a hostname is None, never guessed")

    # ── a fake database and request, to run the impure code ──────────────────
    class FakeDB:
        def __init__(self, selects=None, rowcount=1):
            self.statements = []
            self.selects = list(selects or [])
            self.rowcount = rowcount

        def cursor(self):
            return self

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def execute(self, sql, params=()):
            self.statements.append((sql.split()[0].upper(), sql, params))

        def fetchone(self):
            return self.selects.pop(0) if self.selects else None

        def fetchall(self):
            return self.selects.pop(0) if self.selects else []

        def commit(self):
            pass

        def close(self):
            pass

        def kinds(self):
            return [s[0] for s in self.statements]

    only_one = lambda sid: sid == 1  # noqa: E731 - a subnet-restricted caller: subnet 1; None is not theirs
    everything = lambda sid: True  # noqa: E731 - an unrestricted caller
    flashed = []
    p.flash = lambda msg, cat="message": flashed.append(msg)
    p.redirect = lambda where: "redirect"
    p.url_for = lambda *a, **k: "/x"
    p.jsonify = lambda payload: payload
    p._subnet_map = lambda: smap
    jen_api = types.ModuleType("jen.plugin_api")
    jen_api.decrypt_secret = lambda s: s
    jen_api.normalize_mac = sys.modules["jen.plugin_api"].normalize_mac
    jen_api.like_pattern = sys.modules["jen.plugin_api"].like_pattern
    sys.modules["jen"] = types.ModuleType("jen")
    sys.modules["jen.plugin_api"] = jen_api
    sys.modules["jen"].plugin_api = jen_api

    # ── 1.0.1: switches are judged on their own address ──────────────────────
    for label, host in (("a switch in subnet 2", "10.2.0.2"), ("a switch addressed by hostname", "core-sw.lan")):
        for name, args in (("toggle_switch", (7,)), ("delete_switch", (7,)), ("set_uplink", (7, 12))):
            fdb = FakeDB([{"id": 7, "host": host, "enabled": 1}])
            p._get_db = lambda fdb=fdb: fdb
            p._can = only_one
            p.request = types.SimpleNamespace(form={"value": "up"})
            getattr(p, name)(*args)
            check(
                fdb.kinds() == ["SELECT"] and flashed[-1] == "Switch not found.",
                f"{name}: {label} reads as not found to a caller scoped to subnet 1 — nothing written",
            )
    fdb = FakeDB([{"id": 7, "host": "10.1.0.2", "enabled": 1}])
    p._get_db = lambda fdb=fdb: fdb
    p.set_uplink(7, 12)
    check("UPDATE" in fdb.kinds(), "set_uplink: a switch in the caller's own subnet can be changed")

    # ── 1.0.4: set_uplink validates `value` and does not claim success on 0 rows ──
    fdb = FakeDB([{"id": 7, "host": "10.1.0.2", "enabled": 1}])
    p._get_db = lambda fdb=fdb: fdb
    flashed.clear()
    p.request = types.SimpleNamespace(form={"value": "sideways"})
    p.set_uplink(7, 12)
    check(
        fdb.kinds() == ["SELECT"] and any("Pick one" in m for m in flashed),
        f"set_uplink: an unrecognised value is refused before any UPDATE (got {fdb.kinds()}, {flashed})",
    )
    fdb = FakeDB([{"id": 7, "host": "10.1.0.2", "enabled": 1}], rowcount=0)
    p._get_db = lambda fdb=fdb: fdb
    flashed.clear()
    p.request = types.SimpleNamespace(form={"value": "up"})
    p.set_uplink(7, 999)
    check(
        "UPDATE" in fdb.kinds() and any("not found on this switch" in m for m in flashed),
        f"set_uplink: a stale/garbled ifindex is refused, not reported as updated (got {flashed})",
    )

    # ── 1.0.4: community polling with no VLANs configured refuses, never wipes the switch ──
    # each of these three uses its OWN fresh module: they override _run_snmpbulkwalk/_fdb_positions/
    # _current_subnet_for_mac/_get_db, which the poll and search tests further down still depend on.
    fresh1 = load_plugin()
    switch_no_vlans = {"host": "10.1.0.2", "vlan_indexing": "community", "vlans": ""}
    try:
        fresh1._fdb_positions(switch_no_vlans, "public", {})
        raised = False
    except fresh1._PollError as e:
        raised = "VLAN" in str(e)
    check(raised, "_fdb_positions: community indexing with no VLANs configured raises _PollError, not {}")

    # ── 1.0.4: a DB failure recording a poll does not put its own text in a rendered column ──
    fresh2 = load_plugin()
    fresh2._run_snmpbulkwalk = lambda *a, **k: ""
    fresh2._fdb_positions = lambda *a, **k: {}
    recorded = []
    fresh2._record_poll_result = lambda switch_id, error: recorded.append(error)

    def db_down_poll(*a, **k):
        raise RuntimeError("Access denied for user 'jen'@'10.9.9.9' marker-q96")

    fresh2._get_db = db_down_poll
    fresh2._poll_switch({"id": 7, "name": "sw", "host": "10.1.0.2", "community": ""})
    check(
        recorded and "marker-q96" not in recorded[-1] and "10.9.9.9" not in recorded[-1],
        f"_poll_switch: a DB failure's own text never reaches sp_switches.last_error (got {recorded})",
    )

    # ── 1.0.4: the search provider raises the candidate pool without lowering the result cap ──
    fresh3 = load_plugin()
    many_rows = [
        {"mac": f"aa:bb:cc:dd:ee:{i:02x}", "switch_name": "s", "host": "10.1.0.2", "ifname": "Gi1"} for i in range(200)
    ]
    fresh3._subnet_map = lambda: {1: {"cidr": "10.1.0.0/24"}, 2: {"cidr": "10.2.0.0/24"}}
    fresh3.url_for = lambda *a, **k: "/x"
    sql = None

    class _CapturingDB(FakeDB):
        def execute(self, sql_text, params=()):
            nonlocal sql
            sql = sql_text
            super().execute(sql_text, params)

    fresh3._get_db = lambda: _CapturingDB([list(many_rows)])
    got = fresh3._switchport_search("Gi", [], True)
    check("LIMIT 200" in sql, f"_switchport_search: the candidate pool is 200, not 20 (got {sql!r})")
    check(len(got) == 20, f"_switchport_search: still stops at 20 results (got {len(got)})")
    fdb = FakeDB([{"id": 7, "host": "core-sw.lan", "enabled": 1}])
    p._get_db = lambda fdb=fdb: fdb
    p._can = everything
    p.delete_switch(7)
    check("DELETE" in fdb.kinds(), "delete_switch: an unrestricted caller may remove a switch addressed by hostname")

    # ── 1.0.1: adding a switch validates the host and judges its subnet ──────
    for label, host, can in (
        ("an option-shaped host", "-v3", everything),
        ("a hostname, for a scoped caller", "core-sw.lan", only_one),
        ("an address in another subnet, for a scoped caller", "10.2.0.5", only_one),
    ):
        fdb = FakeDB()
        p._get_db = lambda fdb=fdb: fdb
        p._can = can
        p.request = types.SimpleNamespace(form={"name": "sw", "host": host, "vlan_indexing": "none"})
        p.add_switch()
        check(fdb.statements == [], f"add_switch: {label} is refused, nothing stored")
    fdb = FakeDB()
    p._get_db = lambda fdb=fdb: fdb
    p._can = only_one
    p.request = types.SimpleNamespace(form={"name": "sw", "host": "10.1.0.5", "vlan_indexing": "none"})
    p.add_switch()
    check("INSERT" in fdb.kinds(), "add_switch: an address in the caller's own subnet is accepted")

    # ── 1.0.1: the page lists only the switches the caller may see, with counts ─
    switches = [
        {"id": 1, "name": "mine", "host": "10.1.0.2", "vlan_indexing": "none", "vlans": None, "enabled": 1},
        {"id": 2, "name": "theirs", "host": "10.2.0.2", "vlan_indexing": "none", "vlans": None, "enabled": 1},
        {"id": 3, "name": "by-name", "host": "core-sw.lan", "vlan_indexing": "none", "vlans": None, "enabled": 1},
    ]
    ports = [
        {"ifindex": 1, "ifname": "Gi1", "ifalias": "", "is_uplink": None, "mac_count": 37},
        {"ifindex": 2, "ifname": "Gi2", "ifalias": "", "is_uplink": None, "mac_count": 1},
    ]
    for label, can, expected in (
        ("a scoped caller", only_one, ["mine"]),
        ("an unrestricted caller", everything, ["mine", "theirs", "by-name"]),
    ):
        fdb = FakeDB(
            [[dict(s) for s in switches], [dict(x) for x in ports], [dict(x) for x in ports], [dict(x) for x in ports]]
        )
        p._get_db = lambda fdb=fdb: fdb
        p._can = can
        rows = p._switch_rows()
        check(
            [s["name"] for s in rows] == expected,
            f"_switch_rows: {label} sees {expected} (got {[s['name'] for s in rows]})",
        )
    check(
        [x["uplink"] for x in rows[0]["ports"]] == [True, False],
        "_switch_rows: a port with 37 MACs is flagged an uplink, one with 1 is not — from the STORED count",
    )

    # ── 1.0.1: polling records every port's real MAC count, uplinks included ─
    IFINDEX = "".join(f".1.3.6.1.2.1.17.1.4.1.2.{n} = INTEGER: {10100 + n}\n" for n in (1, 2))
    NAMES = "".join(f'.1.3.6.1.2.1.31.1.1.1.1.{10100 + n} = STRING: "Gi{n}"\n' for n in (1, 2))
    ALIASES = "".join(f'.1.3.6.1.2.1.31.1.1.1.18.{10100 + n} = STRING: ""\n' for n in (1, 2))
    fdb_lines = [f".1.3.6.1.2.1.17.7.1.2.2.1.2.10.0.0.0.0.0.{n} = INTEGER: 1\n" for n in range(1, 10)]  # 9 MACs, port 1
    fdb_lines.append(".1.3.6.1.2.1.17.7.1.2.2.1.2.10.0.0.0.0.1.1 = INTEGER: 2\n")  # 1 MAC, port 2
    walks = {
        p.OID_DOT1D_BASE_PORT_IFINDEX: IFINDEX,
        p.OID_IF_NAME: NAMES,
        p.OID_IF_ALIAS: ALIASES,
        p.OID_DOT1Q_TP_FDB_PORT: "".join(fdb_lines),
    }
    p._run_snmpbulkwalk = lambda host, community, oid, timeout=20: walks[oid]
    fdb = FakeDB([[], [], []])  # port overrides, old positions, previously-here rows
    p._get_db = lambda: fdb
    p._poll_switch({"id": 4, "name": "s", "host": "10.1.0.2", "community": "", "vlan_indexing": "none", "vlans": None})
    stored = {s[2][1]: s[2][4] for s in fdb.statements if s[0] == "INSERT" and "sp_ports" in s[1]}
    check(
        stored == {10101: 9, 10102: 1},
        f"_poll_switch: the uplink-shaped port stores its 9 MACs, the desk port its 1 (got {stored})",
    )
    located_inserts = [s for s in fdb.statements if s[0] == "INSERT" and "sp_mac_ports" in s[1]]
    check(len(located_inserts) == 1, "_poll_switch: only the MAC NOT behind the auto-detected uplink is located")

    # ── 1.0.1: a move sends the alert, in the MAC's own subnet, and the event ─
    sent, emitted = [], []
    jen_api.send_alert = lambda alert_type, subnet_id=None, scoped=False, **kw: sent.append(
        (alert_type, subnet_id, scoped, kw)
    )
    jen_api.emit = lambda kind, **kw: emitted.append((kind, kw))
    p._port_label = lambda switch_id, ifindex: f"sw{switch_id}:{ifindex}"
    # ── 1.1.4: a move is announced in the subnet of the SWITCHES it names, never the client's own ─
    # switch ids 1 and 2 are in subnet 2 (B), 3 is in subnet 3 (C), 4 is hostname-addressed (unattributable);
    # the client is in subnet 1 (A) in every case: that must decide nothing
    switch_subnet = {1: 2, 2: 2, 3: 3, 4: None}
    p._switch_subnet_by_id = lambda switch_id: switch_subnet.get(switch_id)
    p._current_subnet_for_mac = lambda mac: 1
    for label, old, new, expect_subnet in (
        ("both switches in B: the move is B's", (1, 12), (2, 7), 2),
        ("B then C: no one subnet, unrestricted only", (1, 12), (3, 7), None),
        ("B then an unattributable switch: unrestricted only", (1, 12), (4, 7), None),
        ("two unattributable switches: unrestricted only, never 'the same subnet None'", (4, 1), (4, 2), None),
    ):
        sent.clear()
        emitted.clear()
        p._emit_move("aa:bb:cc:dd:ee:ff", old, new)
        expect_alert = (
            "switchport_moved",
            expect_subnet,
            True,
            {"mac": "aa:bb:cc:dd:ee:ff", "old": f"sw{old[0]}:{old[1]}", "new": f"sw{new[0]}:{new[1]}"},
        )
        check(sent == [expect_alert], f"_emit_move: {label} - the alert (got {sent})")
        check(
            len(emitted) == 1
            and emitted[0][0] == "plugin.switchport.moved"
            and emitted[0][1]["subnet_id"] == expect_subnet,
            f"_emit_move: {label} - the Timeline event carries the same subnet (got {emitted})",
        )
    check(all(c[1] != 1 for c in sent), "_emit_move: the client's own subnet (A) is never what a move is announced in")

    # _move_subnet reads the switches through the stored hosts and Jen's subnet map
    p2 = load_plugin()
    p2._subnet_map = lambda: {2: {"cidr": "10.2.0.0/24"}, 3: {"cidr": "10.3.0.0/24"}}
    hosts = {1: "10.2.0.2", 2: "10.2.0.3", 3: "10.3.0.2", 4: "core-sw.lan"}

    def hosts_db(*ids):
        fdb = FakeDB([{"host": hosts[i]} for i in ids])  # ONE connection object: its rows are consumed in order
        return lambda: fdb

    p2._get_db = hosts_db(1, 2)
    check(
        p2._move_subnet((1, 1), (2, 1)) == 2,
        "_move_subnet: two switches in the same subnet read from their stored hosts",
    )
    p2._get_db = hosts_db(1, 3)
    check(p2._move_subnet((1, 1), (3, 1)) is None, "_move_subnet: switches in different subnets is None")
    p2._get_db = hosts_db(4, 4)
    check(p2._move_subnet((4, 1), (4, 2)) is None, "_move_subnet: two hostname-addressed switches is None, not 'equal'")
    p2._get_db = hosts_db()
    check(p2._move_subnet((8, 1), (9, 1)) is None, "_move_subnet: switches that no longer exist are None")

    # ── 1.0.1: the locate API — a MAC with no subnet is for an unrestricted key only ─
    def key_can(key, subnet_id, *, allow_unattributed=False):
        scope = key.get("subnet_ids")
        if scope is None:
            return True
        return subnet_id is not None and subnet_id in scope

    jen_api.api_key_can_access_subnet = key_can
    # ── 1.1.2: the page, the API and the search all judge each stored position by ITS switch's subnet ──
    smap_q = {1: {"name": "A", "cidr": "10.1.0.0/24"}, 2: {"name": "B", "cidr": "10.2.0.0/24"}}
    p._subnet_map = lambda: smap_q
    pos_a = {
        "switch_name": "sw-a", "host": "10.1.0.2", "ifindex": 3, "ifname": "Gi1/0/3", "ifalias": "desk", "is_uplink": None,
        "mac_count": 1, "vlan": 20, "first_seen": None, "last_seen": None,
    }  # fmt: skip
    pos_b = dict(pos_a, switch_name="sw-b", host="10.2.0.9", ifname="Gi2/0/1", ifalias="rack", vlan=30)
    pos_name = dict(pos_a, switch_name="sw-name", host="core-sw.lan")
    # the client is in subnet 1 NOW in every case below: that must decide nothing about the stored positions
    p._current_subnet_for_mac = lambda mac: 1
    for label, positions, key, expect_switch in (
        ("A-newest-on-B: a key scoped to A is given the A switch only", [pos_b, pos_a], {"subnet_ids": [1]}, "sw-a"),
        ("newest on A, older on B: the A switch", [pos_a, pos_b], {"subnet_ids": [1]}, "sw-a"),
        ("only on B: a key scoped to A is told 'not located'", [pos_b], {"subnet_ids": [1]}, None),
        ("only on a hostname-addressed switch, a scoped key", [pos_name], {"subnet_ids": [1]}, None),
        ("A-newest-on-B, an unrestricted key sees the newest (B)", [pos_b, pos_a], {"subnet_ids": None}, "sw-b"),
        ("a key scoped to both sees the newest", [pos_b, pos_a], {"subnet_ids": [1, 2]}, "sw-b"),
        ("a scoped key, a MAC no switch has reported", [], {"subnet_ids": [1]}, None),
    ):
        p._get_db = lambda positions=positions: FakeDB([[dict(x) for x in positions]])
        sys.modules["flask"].g = types.SimpleNamespace(api_key=key)
        result = p._api_locate("aa:bb:cc:dd:ee:01")
        body = result[0] if isinstance(result, tuple) else result
        check(
            not isinstance(result, tuple)
            and body.get("located") is (expect_switch is not None)
            and body.get("switch") == expect_switch
            and ("sw-b" not in str(body) or expect_switch == "sw-b"),
            f"_api_locate: {label} (got {result})",
        )
    # the API no longer refuses a scoped key because of the MAC's own subnet: same answer for every unseen MAC
    p._current_subnet_for_mac = lambda mac: 2
    p._get_db = lambda: FakeDB([[dict(pos_a)]])
    sys.modules["flask"].g = types.SimpleNamespace(api_key={"subnet_ids": [1]})
    check(
        p._api_locate("aa:bb:cc:dd:ee:01").get("switch") == "sw-a",
        "_api_locate: a position on the key's own switch is returned whatever subnet the MAC is in now",
    )
    p._current_subnet_for_mac = lambda mac: 1

    # the page: index() through the same judgement
    p.render_template = lambda name, **kw: kw
    real_switch_rows = p._switch_rows
    p._switch_rows = list
    p.url_for = lambda *a, **k: "/x"
    for label, can, positions, expected in (
        (
            "A-newest-on-B, an A caller: the A switch, 'last seen' (a restricted caller)",
            only_one,
            [pos_b, pos_a],
            ("sw-a", True),
        ),
        (
            "newest on A, an A caller: the same words, 'last seen' (never 'is on')",
            only_one,
            [pos_a, pos_b],
            ("sw-a", True),
        ),
        ("only on B: not located", only_one, [pos_b], None),
        ("an unrestricted caller: the newest, B, 'is on'", everything, [pos_b, pos_a], ("sw-b", False)),
    ):
        p._can = can
        p._get_db = lambda positions=positions: FakeDB([[dict(x) for x in positions]])
        p.request = types.SimpleNamespace(args={"mac": "AA:BB:CC:DD:EE:01"})
        located = p.index()["located"]
        got = (located.get("switch_name"), located.get("restricted")) if located.get("switch_name") else None
        check(got == expected, f"index: {label} (got {got})")
        check(
            ("sw-b" not in str(located)) == (expected is None or expected[0] == "sw-a"),
            "index: the page context never carries the hidden switch",
        )
    p.request = types.SimpleNamespace(args={"mac": "aa:bb:cc:dd:ee:01"})
    p._get_db = lambda: (_ for _ in ()).throw(RuntimeError("db down marker-q147"))
    check(
        p.index()["located"] == {"mac": "aa:bb:cc:dd:ee:01"},
        "index: a database failure while locating reads as 'not reported', no exception text",
    )
    p.request = None
    p._switch_rows = real_switch_rows

    # ── the search provider: the row carries the SWITCH's subnet, and hidden switches' rows never leave ──
    rows = [
        {"mac": "aa:bb:cc:dd:ee:01", "switch_name": "sw-a", "host": "10.1.0.2", "ifname": "Gi1"},
        {"mac": "aa:bb:cc:dd:ee:02", "switch_name": "sw-b", "host": "10.2.0.9", "ifname": "Gi2"},
        {"mac": "aa:bb:cc:dd:ee:03", "switch_name": "sw-name", "host": "core-sw.lan", "ifname": "Gi3"},
    ]
    # every client is in subnet 1 now, so a row reporting the CLIENT's subnet would pass for all three
    p._current_subnet_for_mac = lambda mac: 1
    for label, accessible, all_subnets, expected in (
        ("a scoped caller", [1], False, {"aa:bb:cc:dd:ee:01": 1}),
        ("a caller scoped to B", [2], False, {"aa:bb:cc:dd:ee:02": 2}),
        (
            "an unrestricted caller",
            [],
            True,
            {"aa:bb:cc:dd:ee:01": 1, "aa:bb:cc:dd:ee:02": 2, "aa:bb:cc:dd:ee:03": None},
        ),
    ):
        p._get_db = lambda: FakeDB([list(rows)])
        got = {r["title"]: r["subnet_id"] for r in p._switchport_search("Gi", accessible, all_subnets)}
        check(got == expected, f"_switchport_search: {label} gets {expected} (got {got})")
    # an exact-MAC search: A-newest-on-B shows the A switch only; only-B shows nothing
    mac_rows = [
        {"mac": "aa:bb:cc:dd:ee:01", "switch_name": "sw-b", "host": "10.2.0.9", "ifname": "Gi2"},
        {"mac": "aa:bb:cc:dd:ee:01", "switch_name": "sw-a", "host": "10.1.0.2", "ifname": "Gi1"},
    ]
    p._get_db = lambda: FakeDB([[dict(r) for r in mac_rows]])
    got = [r["subtitle"] for r in p._switchport_search("aa:bb:cc:dd:ee:01", [1], False)]
    check(got == ["sw-a · Gi1"], f"_switchport_search: an exact MAC, A caller: the A switch only (got {got})")
    p._get_db = lambda: FakeDB([[dict(mac_rows[0])]])
    check(
        p._switchport_search("aa:bb:cc:dd:ee:01", [1], False) == [],
        "_switchport_search: an exact MAC whose only position is on B finds nothing for an A caller",
    )
    p._get_db = lambda: FakeDB([[dict(mac_rows[0])] * 5 + [dict(mac_rows[1])]])
    check(
        [r["subtitle"] for r in p._switchport_search("aa:bb:cc:dd:ee:01", [1], False)] == ["sw-a · Gi1"],
        "_switchport_search: five hidden positions ahead of a visible one do not hide it (the cap comes after the scope)",
    )

    # ── 1.0.3: a database failure never reaches the page ─────────────────────
    def db_down(*a, **k):
        raise RuntimeError("Access denied for user 'jen'@'10.9.9.9' marker-q96")

    flashed.clear()
    p._can = everything
    p._get_db = db_down
    p.request = types.SimpleNamespace(form={"name": "x", "host": "10.1.0.5", "vlan_indexing": "none"}, args={})
    p.add_switch()
    check(
        flashed and all("marker-q96" not in m and "10.9.9.9" not in m for m in flashed) and "Jen's log" in flashed[-1],
        f"add_switch: a database failure shows a generic message and no exception text (got {flashed})",
    )

    # ── 1.0.3: the MAC's subnet is Jen's ONE precedence ──────────────────────
    api = types.ModuleType("jen.plugin_api")
    api.client_subnet_for_mac = lambda mac: {"aa:bb:cc:dd:ee:09": 4}.get(mac)
    sys.modules["jen"] = types.ModuleType("jen")
    sys.modules["jen.plugin_api"] = api
    sys.modules["jen"].plugin_api = api
    fresh = load_plugin()
    check(
        fresh._current_subnet_for_mac("aa:bb:cc:dd:ee:09") == 4
        and fresh._current_subnet_for_mac("aa:bb:cc:dd:ee:10") is None,
        "_current_subnet_for_mac: answered by plugin_api.client_subnet_for_mac, not a private copy",
    )

    # ── register(): runs end to end against a stub that enforces Jen's rules ──
    calls = _stub_jen_plugin_api()
    try:
        p.register(_FakeApp())
        registered = True
    except Exception as e:
        registered = False
        print(f"      register() raised: {e}")
    check(registered, "register(): runs end to end without raising against a real-rule stub")
    check(
        calls["alert_types"] == ["switchport_moved"],
        f"register(): the moved alert type is registered under the plugin's own prefix (got {calls['alert_types']})",
    )
    check(
        calls["periodic"] == [("switchport", "poll", 10)],
        f"register(): the poll runs every 10 minutes (got {calls['periodic']})",
    )
    check(
        len(calls["row_actions"]) == 3 and len(calls["search"]) == 1,
        "register(): three row actions and one search provider",
    )
    check(
        len(calls["investigation"]) == 1
        and calls["investigation"][0][0] == ("switchport",)
        and calls["investigation"][0][1]["fn"] is p._investigate,
        "register(): exactly one investigation provider, the plugin's own",
    )

    # ── 1.1.0: the investigation provider ────────────────────────────────────
    check(
        p.in_scope(1, [1], False) and not p.in_scope(2, [1], False) and not p.in_scope(None, [1], False),
        "in_scope: a restricted caller sees only its own subnets, and None is never allow",
    )
    check(p.in_scope(None, [], True), "in_scope: an unrestricted caller sees an unattributed MAC")
    check(p.investigation_card([]) is None, "investigation_card: a MAC never located adds no card")
    here = {
        "switch_name": "sw1", "host": "10.1.0.2", "ifindex": 3, "ifname": "Gi1/0/3", "ifalias": "desk 12", "is_uplink": None,
        "mac_count": 1, "vlan": 20, "first_seen": None, "last_seen": None,
    }  # fmt: skip
    card = p.investigation_card([here])
    check(
        card["status"] == "ok"
        and "sw1" in card["summary"]
        and "Gi1/0/3" in card["summary"]
        and "VLAN 20" in card["summary"],
        f"investigation_card: the switch, port and VLAN in the summary (got {card['summary']!r})",
    )
    check(
        {"label": "Port", "value": "Gi1/0/3 - desk 12"} in card["rows"],
        "investigation_card: the port row carries the alias",
    )
    old = dict(here, switch_name="sw0", ifname="Gi0/9")
    moved = p.investigation_card([here, old])
    check(
        "moved" in moved["summary"] and "sw0" in moved["summary"] and moved["status"] == "ok",
        f"investigation_card: a second switch's older position reads as a move (got {moved['summary']!r})",
    )
    pinned = p.investigation_card([dict(here, is_uplink=1)])
    check(
        pinned["status"] == "warn" and "uplink" in pinned["summary"],
        "investigation_card: a port now treated as an uplink is a warn card",
    )
    crowded = p.investigation_card([dict(here, mac_count=40)])
    check(crowded["status"] == "warn", "investigation_card: past the MAC-count threshold is an uplink too")
    unpinned = p.investigation_card([dict(here, is_uplink=0, mac_count=40)])
    check(unpinned["status"] == "ok", "investigation_card: a hand pin to NOT an uplink beats the count")

    # ── 1.1.1: each STORED position is judged by its OWN switch's subnet (the one its address is in) ──
    import datetime as _dt

    smap = {1: {"cidr": "10.1.0.0/24"}, 2: {"cidr": "10.2.0.0/24"}}
    in_b = dict(
        here,
        switch_name="sw-b",
        host="10.2.0.9",
        ifname="Gi2/0/1",
        ifalias="",
        last_seen=_dt.datetime(2026, 10, 2, 9, 30),
    )
    in_a = dict(here, switch_name="sw-a", host="10.1.0.2", ifname="Gi1/0/3")
    by_name = dict(here, switch_name="sw-name", host="core-sw.lan")
    vis, restricted = p.positions_in_scope([in_a], smap, [1], False)
    check(
        vis == [in_a] and restricted is True,
        "positions_in_scope: a position on a switch in the caller's subnet is visible; a scoped caller is 'restricted'",
    )
    vis, restricted = p.positions_in_scope([in_b], smap, [1], False)
    check(
        vis == [] and restricted is True, "positions_in_scope: a position on a switch in another subnet is not visible"
    )
    check(
        p.positions_in_scope([in_b, in_a], smap, [1], False)
        == p.positions_in_scope([in_a], smap, [1], False)
        == p.positions_in_scope([in_a, in_b], smap, [1], False),
        "positions_in_scope: a scoped caller's answer is the same with a hidden newer position, a hidden older one, or none "
        "- it carries nothing about the positions it dropped",
    )
    check(
        p.positions_in_scope([in_a], smap, [], True)[1] is False
        and p.positions_in_scope([in_a], smap, [1], False, can=lambda sid: True)[1] is False
        and p.positions_in_scope([in_a], smap, [1], False, can=lambda sid: sid == 1)[1] is True,
        "positions_in_scope: 'restricted' is whether the CALLER can see every subnet (None allowed), not a fact about the positions",
    )
    check(
        p.positions_in_scope([by_name], smap, [1], False)[0] == []
        and p.positions_in_scope([by_name], smap, [], True)[0] == [by_name],
        "positions_in_scope: a switch addressed by hostname has no subnet - unrestricted callers only, never read as allow",
    )
    check(
        p.positions_in_scope([in_b, in_a], smap, [1, 2], False)[0] == [in_b, in_a]
        and p.positions_in_scope([in_b, in_a], smap, [], True) == ([in_b, in_a], False),
        "positions_in_scope: a caller who may see both switches, or every subnet, sees every position",
    )
    last = p.investigation_card([in_a], restricted=True)
    check(
        last["summary"].startswith("Last seen on sw-a") and "moved" not in last["summary"],
        f"investigation_card: a restricted caller's card says 'last seen', never 'on' (got {last['summary']!r})",
    )
    stamped = p.investigation_card([dict(in_a, last_seen=_dt.datetime(2026, 10, 1, 7, 0))], restricted=True)
    check("at 2026-10-01 07:00 UTC" in stamped["summary"], "investigation_card: 'last seen' carries its time")
    check(
        "moved" not in p.investigation_card([in_a, dict(old, host="10.1.0.5")], restricted=True)["summary"],
        "investigation_card: a restricted caller's card makes no claim about a move",
    )
    check(
        p.investigation_card([in_a], restricted=False)["summary"].startswith("On sw-a"),
        "investigation_card: an unrestricted caller keeps 'On' when the newest position is theirs",
    )

    # the impure provider, end to end through the plugin's own query and scope check
    subject = types.SimpleNamespace(mac="AA:BB:CC:DD:EE:01")
    p._current_subnet_for_mac = lambda mac: 1
    p._subnet_map = lambda: smap
    fdb = FakeDB([[dict(here)]])
    p._get_db = lambda: fdb
    got = p._investigate(subject, [1], False)
    check(
        got is not None and got["href"] == "/network/switchport?mac=aa:bb:cc:dd:ee:01" and "sw1" in got["summary"],
        f"_investigate: the card for a seeded client, linking to the plugin's own page (got {got})",
    )
    check(
        "mp.mac=%s" in fdb.statements[0][1] and fdb.statements[0][2] == ("aa:bb:cc:dd:ee:01",),
        "_investigate: the lookup is the one parameterised MAC query",
    )
    p._get_db = lambda: FakeDB([[]])
    check(p._investigate(subject, [1], False) is None, "_investigate: an unknown client gets None")
    # the leak direction: stored on a switch in B, the client has since moved to A - a caller scoped to A must NOT see it
    p._get_db = lambda: FakeDB([[dict(in_b)]])
    check(
        p._investigate(subject, [1], False) is None,
        "_investigate: a client whose only positions are on switches in B gets no card for a caller scoped to A, wherever it is now",
    )
    p._get_db = lambda: FakeDB([[dict(in_b)]])
    check(
        p._investigate(subject, [1, 2], False) is not None and p._investigate(subject, [], True) is not None,
        "_investigate: the same position is shown to a caller who may see B, and to an unrestricted one",
    )
    p._get_db = lambda: FakeDB([[dict(in_b), dict(in_a)]])
    mixed = p._investigate(subject, [1], False)
    check(
        mixed is not None
        and "sw-b" not in str(mixed)
        and "Gi2/0/1" not in str(mixed)
        and mixed["summary"].startswith("Last seen on sw-a"),
        f"_investigate: a mix shows only the visible switch, as 'last seen' because the newest was hidden (got {mixed})",
    )
    p._get_db = lambda: FakeDB([[dict(in_a), dict(in_b)]])
    older_hidden = p._investigate(subject, [1], False)
    check(
        older_hidden is not None
        and older_hidden["summary"].startswith("Last seen on sw-a")
        and "sw-b" not in str(older_hidden)
        and "moved" not in older_hidden["summary"],
        f"_investigate: the newest visible, an older one hidden: the same 'last seen' words, no move claim, no hidden name (got {older_hidden})",
    )
    # 1.1.3: a scoped caller's output is IDENTICAL with or without a hidden position - the card, the page and the API
    p._get_db = lambda: FakeDB([[dict(in_a)]])
    card_without = p._investigate(subject, [1], False)
    p._can = only_one
    p.render_template = lambda name, **kw: kw
    real_rows = p._switch_rows
    p._switch_rows = list
    p.request = types.SimpleNamespace(args={"mac": "aa:bb:cc:dd:ee:01"})
    page_without = p.index()["located"]
    sys.modules["jen.plugin_api"].api_key_can_access_subnet = key_can  # the register() stub above replaced the module
    sys.modules["flask"].g = types.SimpleNamespace(api_key={"subnet_ids": [1]})
    api_without = p._api_locate("aa:bb:cc:dd:ee:01")
    for label, world in (
        ("a NEWER hidden position on B", [in_b, in_a]),
        ("an OLDER hidden position on B", [in_a, in_b]),
        ("two hidden positions on B around it", [in_b, in_a, dict(in_b, ifname="Gi2/0/2")]),
    ):
        p._get_db = lambda world=world: FakeDB([[dict(x) for x in world]])
        check(
            p._investigate(subject, [1], False) == card_without,
            f"_investigate: with {label} the A-scoped card is identical to the same world without B",
        )
        p._get_db = lambda world=world: FakeDB([[dict(x) for x in world]])
        check(
            p.index()["located"] == page_without,
            f"index: with {label} the A-scoped page is identical to the same world without B",
        )
        p._get_db = lambda world=world: FakeDB([[dict(x) for x in world]])
        check(
            p._api_locate("aa:bb:cc:dd:ee:01") == api_without,
            f"_api_locate: with {label} the A-scoped key's answer is identical to the same world without B",
        )
    p._get_db = lambda: FakeDB([[dict(in_a)]])
    check(
        p._investigate(subject, [], True)["summary"].startswith("On sw-a"),
        "_investigate: an unrestricted caller keeps 'On' when the newest position is theirs",
    )
    p.request = None
    p._switch_rows = real_rows
    p._get_db = lambda: FakeDB([[dict(in_b, ifname=f"Gi9/0/{i}") for i in range(6)] + [dict(in_a)]])
    check(
        p._investigate(subject, [1], False) is not None,
        "_investigate: six hidden positions do not push a visible one out of the card (the LIMIT comes after the scope)",
    )
    p._get_db = lambda: FakeDB([[dict(by_name)]])
    check(
        p._investigate(subject, [1], False) is None and p._investigate(subject, [], True) is not None,
        "_investigate: a switch addressed by hostname is for an unrestricted caller only",
    )
    p._current_subnet_for_mac = lambda mac: None  # the client's own subnet no longer decides anything
    p._get_db = lambda: FakeDB([[dict(here)]])
    check(
        p._investigate(subject, [1], False) is not None,
        "_investigate: where the client is now neither widens nor narrows what its stored positions show",
    )
    check(
        p._investigate(types.SimpleNamespace(mac=""), [1], True) is None
        and p._investigate(types.SimpleNamespace(mac="not-a-mac"), [1], True) is None,
        "_investigate: a subject with no (or an invalid) MAC gets None",
    )

    # ── 1.1.5: a database failure loading a switch is a refusal, not a 500 ───
    import logging

    class _Capture(logging.Handler):
        def __init__(self):
            super().__init__()
            self.lines = []

        def emit(self, record):
            self.lines.append(record.getMessage())

    class _Boom(Exception):
        pass

    def boom_db():
        raise _Boom("Access denied for user 'jen'@'10.9.9.9' marker-q174")

    s = load_plugin()
    capture = _Capture()
    s.logger.addHandler(capture)
    s._get_db = boom_db
    row, why = s._load_switch(7)
    check(
        row is None and why == "Could not load the switch; the details are in Jen's log.",
        f"_load_switch: a database failure is a refusal with a generic sentence (got {row!r}, {why!r})",
    )
    check(
        capture.lines
        and all("marker-q174" not in m and "10.9.9.9" not in m for m in capture.lines)
        and any("_Boom" in m for m in capture.lines),
        f"_load_switch: the failure is logged by class name only (got {capture.lines})",
    )
    s.logger.removeHandler(capture)
    said = []
    s.flash = lambda msg, cat="message": said.append(msg)
    s.redirect = lambda where: "redirect"
    s.url_for = lambda *a, **k: "/x"
    s.request = types.SimpleNamespace(form={"value": "up"}, args={})
    for name, args in (("toggle_switch", (7,)), ("delete_switch", (7,)), ("set_uplink", (7, 12))):
        said.clear()
        check(
            getattr(s, name)(*args) == "redirect"
            and said == ["Could not load the switch; the details are in Jen's log."],
            f"{name}: a database failure while loading the switch is the generic refusal, no exception text (got {said})",
        )

    # ── 1.1.5: a string that is not a MAC says so; a valid MAC the caller may not see is the not-found answer ──
    seen = {}
    s.render_template = lambda name, **kw: seen.update(kw) or kw
    s._switch_rows = list
    s._locate_mac = lambda mac, can=None: None  # nothing visible: a missing MAC and a hidden one are the same
    s.request = types.SimpleNamespace(args={"mac": "not-a-mac"})
    page = s.index()
    check(
        page["located"] is None,
        "index: a string that is not a MAC has no `located` (the template says it is not a MAC)",
    )
    s.request = types.SimpleNamespace(args={"mac": "AA-BB-CC-DD-EE-FF"})
    page = s.index()
    check(
        page["located"] == {"mac": "aa:bb:cc:dd:ee:ff"},
        f"index: a valid MAC with no visible position is the same answer whether it is missing or hidden (got {page['located']})",
    )

    try:
        import jinja2
    except ImportError:  # the harness is stdlib-only; verify.py (which needs jinja2) parses the template anyway
        jinja2 = None
    if jinja2 is not None:
        # A faithful copy of Jen's templates/_investigate.html (macro + the three kinds) and a bare base: enough to render
        # the page's own template through the real Jinja and see what the person would read.
        macro = (
            '{% macro investigate_link(who, kind="menu") -%}{%- if who -%}'
            '{%- if kind == "icon" -%}<a href="/client?q={{ who|urlencode }}" class="btn btn-sm btn-secondary" '
            'title="Investigate {{ who }}">{{ icon("search", "", "Investigate") }}</a>'
            '{%- else -%}<a href="/client?q={{ who|urlencode }}" class="action-menu-item">{{ icon("search") }} Investigate</a>'
            "{%- endif -%}{%- endif -%}{%- endmacro %}"
        )
        env = jinja2.Environment(
            loader=jinja2.DictLoader(
                {
                    "base.html": "{% block title %}{% endblock %}{% block content %}{% endblock %}",
                    "_investigate.html": macro,
                    "switchport/index.html": pathlib.Path(ROOT, "templates", "switchport", "index.html").read_text(
                        encoding="utf-8"
                    ),
                }
            ),
            autoescape=True,
        )
        env.filters["utcfmt"] = lambda v: str(v)
        env.globals.update(
            icon=lambda *a, **k: "[icon]",
            csrf_token=lambda: "t",
            url_for=lambda *a, **k: "/x",
            csp_nonce="n",
            ipv6_enabled=False,
        )
        tpl = env.get_template("switchport/index.html")
        base_ctx = {"switches": [], "vlan_indexing_choices": ["none"], "uplink_threshold": 8, "is_admin": False}
        not_a_mac = tpl.render(query_mac="zzz", located=None, **base_ctx)
        check(
            "That is not a MAC address." in not_a_mac and "Not a valid or accessible" not in not_a_mac,
            "template: a string that is not a MAC reads 'That is not a MAC address.'",
        )
        missing = tpl.render(query_mac="aa:bb:cc:dd:ee:01", located={"mac": "aa:bb:cc:dd:ee:01"}, **base_ctx)
        check(
            "No switch has reported" in missing and "not a MAC" not in missing,
            "template: a valid MAC with nothing visible reads the not-found sentence, not the parse one",
        )
        check(
            "/client?q=aa%3Abb%3Acc%3Add%3Aee%3A01" in missing,
            "template: the not-found sentence for a MAC carries the Investigate link (the macro, not a hand-built href)",
        )
        found = tpl.render(
            query_mac="aa:bb:cc:dd:ee:01",
            located={
                "mac": "aa:bb:cc:dd:ee:01",
                "switch_name": "sw",
                "ifname": "Gi1",
                "ifindex": 1,
                "vlan": None,
                "last_seen": None,
            },
            **base_ctx,
        )
        check("/client?q=aa%3Abb%3Acc%3Add%3Aee%3A01" in found, "template: a located MAC carries the Investigate link")

        # ── 1.1.6 (V52, addition 11): rendered - no switch, one switch, and a MAC asked for with no switch ───────────
        admin_ctx = {**base_ctx, "is_admin": True}
        empty = tpl.render(query_mac="", located=None, **admin_ctx)
        check(
            'class="card first-run"' in empty and 'name="mac"' not in empty and "Locate" not in empty,
            "template: with no switch the page shows the first-run card and no Locate box",
        )
        check(
            empty.count("sp-add-open") == 3 and 'href="/settings/alerts"' in empty,
            "template: an admin gets Add Switch in the header and in the first step, and the link to Settings - Alerts",
        )
        viewer = tpl.render(query_mac="", located=None, **base_ctx)
        check(
            "sp-add-open" not in viewer
            and "Adding a switch needs an admin." in viewer
            and 'href="/settings/alerts"' not in viewer
            and "Settings - Alerts" in viewer,
            "template: a viewer gets the same card with a sentence in place of the button and no link",
        )
        one = {
            "id": 1,
            "name": "core",
            "host": "10.0.0.2",
            "enabled": 1,
            "vlan_indexing": "none",
            "vlans": None,
            "last_poll_at": None,
            "last_error": None,
            "ports": [],
        }
        listed = tpl.render(query_mac="", located=None, **{**admin_ctx, "switches": [one]})
        check(
            "first-run" not in listed and 'name="mac"' in listed and "Locate" in listed and "core" in listed,
            "template: with a switch the page shows Locate and the switch, and no first-run card or rule for one",
        )
        check(
            'name="mac"' in missing and "first-run" in missing and "No switches configured" not in missing,
            "template: a MAC asked for while there is no switch still gets its answer, above the first-run card",
        )

    # ── 1.1.6 (V52, addition 11): the first-run card and the Locate box, read from the template's source ─────────────
    import re as _re

    sp_page = pathlib.Path(ROOT, "templates", "switchport", "index.html").read_text(encoding="utf-8")
    sp_src = pathlib.Path(ROOT, "plugin.py").read_text(encoding="utf-8")
    first = sp_page.find("{% if not switches %}\n{# v1.1.6")
    block = sp_page[first : sp_page.find("{% endif %}", sp_page.find("</ol>", first))]
    steps = _re.findall(r"<li>(.*?)</li>", block, _re.S)
    step_count = len(steps)
    steps += [""] * 3  # a page with fewer steps fails the checks below one by one; it does not stop the run
    check(
        first > 0 and '<div class="card first-run">' in block and "<h3>Getting started</h3>" in block,
        "index.html: with no switch the page shows one first-run card headed Getting started",
    )
    check(
        step_count == 3
        and 'class="btn btn-sm btn-primary sp-add-open">{{ icon("plus") }} Add Switch</button>' in steps[0]
        and "{% if is_admin %}" in steps[0]
        and '"-v2c"' in sp_src,
        f"index.html: the card has three steps and the first carries the Add Switch button, for an admin (got {step_count})",
    )
    check(
        "over SNMP every 10 minutes" in steps[1] and 'register_periodic(PLUGIN_ID, "poll", _tick, 10)' in sp_src,
        "index.html: the second step's 10 minutes is the interval register() gives the poll",
    )
    check(
        '<a href="/settings/alerts">Settings - Alerts</a>' in steps[2]
        and '"Switch Port: device moved"' in steps[2]
        and 'label="Switch Port: device moved"' in sp_src,
        "index.html: the third step links Settings - Alerts and names the alert by the label register() gives it",
    )
    check(
        '{% if switches or query_mac %}\n<div class="card">\n    <form method="GET"' in sp_page
        and "No switches configured yet" not in sp_page,
        "index.html: Locate is drawn when there is a switch or a MAC was asked for, and the one-line empty card is gone",
    )
    check(
        "document.querySelectorAll('.sp-add-open')" in sp_page
        and 'id="sp-add-btn" class="btn btn-primary sp-add-open"' in sp_page
        and "getElementById('sp-add-btn')" not in sp_page,
        "index.html: the header's Add Switch button and the first step's open the same dialog",
    )
    labels = []
    for body in _re.findall(r"<button\b[^>]*>(.*?)</button>", sp_page, _re.S):
        text = _re.sub(r"\{\{.*?\}\}|\{%.*?%\}|<[^>]+>", " ", body, flags=_re.S)
        labels.extend(w for w in text.split() if w[:1].isalpha())
    check(
        labels and all(w[:1].isupper() for w in labels) and "{{ 'Pause' if s.enabled else 'Enable' }}" in sp_page,
        f"index.html: every button's words are Title Case (got {sorted(set(labels))})",
    )
    check(
        _re.search(r"\sstyle\s*=", sp_page) is None
        and sp_page.count("<script") == sp_page.count('<script nonce="{{ csp_nonce }}">')
        and "{% block content_class %}" not in sp_page
        and "back-link" not in sp_page
        and sp_src.count("render_template(") == 1,
        "index.html: no inline style, every script has its nonce, and the plugin's one page is no detail page (no back link)",
    )

    _root = pathlib.Path(__file__).resolve().parent.parent
    _src = (_root / "plugin.py").read_text(encoding="utf-8")
    check(
        not any(w in _src for w in ("lease4", "FROM hosts", "get_kea_db", "ACTIVE_LEASE4")),
        "plugin source reads none of Kea's tables (no lease4, FROM hosts, get_kea_db, ACTIVE_LEASE4)",
    )
    import json as _json

    _man = _json.loads((_root / "manifest.json").read_text(encoding="utf-8"))
    check(_man.get("kea_stores") == ["sql", "api"], 'manifest: "kea_stores" is ["sql", "api"]')

    if failures:
        print(f"\n{len(failures)} check(s) failed")
        return 1
    print("\nall plugin checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
