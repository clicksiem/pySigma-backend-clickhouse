"""Execution tests for correlation rules.

Each test converts a correlation rule, runs the emitted SQL on an embedded ClickHouse (chdb) over a
few planted rows and checks which group keys fire. Skipped when chdb is not installed
(`uv pip install chdb`).

The expected sets follow the Sigma correlation specification: event_count and value_count count inside
the timespan and temporal needs every referenced rule inside one timespan. The condition applies to the
busiest window of each group, so `lt: 5` means no window held 5 events.
"""
from datetime import datetime, timezone

import pytest
from sigma.collection import SigmaCollection
from sigma.backends.clickhouse import ClickhouseBackend

chdb_session = pytest.importorskip("chdb.session")

T0 = 1_760_000_400  # a 10-minute boundary (divisible by 600)

AUTH_BASE = """
title: Failed logon
name: failed_logon
status: test
logsource: {category: authentication}
detection: {sel: {outcome: FAILURE}, condition: sel}
---
"""

CHAIN_BASE = """
title: Encoded PowerShell
name: ps_exec
status: test
logsource: {category: process_creation}
detection: {sel: {cmd_line|contains: '-EncodedCommand'}, condition: sel}
---
title: RDP connection
name: rdp_lat
status: test
logsource: {category: network_connection}
detection: {sel: {dst_port: 3389}, condition: sel}
---
"""

PS = "powershell.exe -EncodedCommand ZQBjAGgAbwA="


def iso(ts):
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


# Timestamp column types and how to write a Unix time (float seconds) as a value of that type.
TS_TYPES = {
    "DateTime": lambda ts: str(int(ts)),
    "DateTime64(3)": lambda ts: f"toDateTime64({ts:.3f}, 3)",
    "String": lambda ts: f"'{iso(ts)}'",
    "UInt32": lambda ts: str(int(ts)),
    "Float64": lambda ts: f"{ts:.3f}",
}


def make_logs(s, ts_type="DateTime"):
    s.query("SET session_timezone = 'UTC'")  # DateTime values print in UTC whatever the host zone
    s.query("DROP TABLE IF EXISTS logs")
    s.query(f"CREATE TABLE logs (timestamp {ts_type}, actor_user String, outcome String, host String, "
            "cmd_line Nullable(String), dst_port Nullable(Int32)) ENGINE = Memory")
    s.ts_value = TS_TYPES[ts_type]


@pytest.fixture
def ch():
    s = chdb_session.Session()
    make_logs(s)
    return s


def insert(s, rows):
    vals = []
    for ts, user, outcome, host, cmd, port in rows:
        vals.append(f"({s.ts_value(ts)}, '{user}', '{outcome}', '{host}', "
                    f"{'NULL' if cmd is None else repr(cmd)}, {'NULL' if port is None else port})")
    s.query("INSERT INTO logs VALUES " + ", ".join(vals))


def rows(s, rules_yaml):
    sql = ClickhouseBackend().convert(SigmaCollection.from_yaml(rules_yaml))[-1]
    out = s.query(sql, "TabSeparatedWithNames").bytes().decode().splitlines()
    cols = out[0].split("\t") if out else []
    return [dict(zip(cols, line.split("\t"))) for line in out[1:]]


def fired(s, rules_yaml, key):
    return {row[key] for row in rows(s, rules_yaml)}


def failures(user, times):
    return [(t, user, "FAILURE", "", None, None) for t in times]


def brute_force(condition, group_by="actor_user", timespan="10m"):
    group = f"group-by: [{group_by}], " if group_by else ""
    return AUTH_BASE + f"""
title: Brute force
status: test
correlation: {{type: event_count, rules: [failed_logon], {group}timespan: {timespan}, condition: {condition}}}
"""


def test_event_count_ignores_failures_spread_over_days(ch):
    """12 failures in 5 minutes must fire; 12 failures one hour apart must not (timespan 10m)."""
    insert(ch, failures("burst", [T0 + 20 * i for i in range(12)])
               + failures("spread", [T0 + 3600 * i for i in range(12)]))
    assert fired(ch, brute_force("{gte: 10}"), "actor_user") == {"burst"}


def test_event_count_catches_burst_across_window_boundary(ch):
    """12 failures inside 10 minutes that cross a 10-minute boundary must fire. A sliding window catches
    this; a fixed (tumbling) bucket per 10 minutes does not, because each bucket holds only 6."""
    insert(ch, failures("straddle", [T0 - 290 + 45 * i for i in range(6)] + [T0 + 10 + 45 * i for i in range(6)]))
    assert fired(ch, brute_force("{gte: 10}"), "actor_user") == {"straddle"}


@pytest.mark.parametrize(
    "condition, expected",
    [
        ("{gt: 5}", {"seven"}),
        ("{gte: 5}", {"five", "seven"}),
        ("{lt: 5}", {"three"}),
        ("{lte: 5}", {"three", "five"}),
        ("{eq: 5}", {"five"}),
        ("{neq: 5}", {"three", "seven"}),
    ],
)
def test_event_count_condition_operators(ch, condition, expected):
    """Each user has one burst (3, 5 or 7 failures in a few minutes) and 4 more failures a day apart.
    Every operator compares the busiest 10-minute window, never the user's total."""
    for user, burst in (("three", 3), ("five", 5), ("seven", 7)):
        insert(ch, failures(user, [T0 + 30 * i for i in range(burst)] + [T0 + 86400 * (i + 1) for i in range(4)]))
    assert fired(ch, brute_force(condition), "actor_user") == expected


def test_event_count_without_group_by(ch):
    """Without group-by the query returns one row when the condition holds and no row otherwise,
    also when no event matched at all (an aggregate without GROUP BY would otherwise return a row)."""
    rule = brute_force("{gte: 10}", group_by=None)
    lt_rule = brute_force("{lt: 10}", group_by=None)
    assert rows(ch, lt_rule) == []
    insert(ch, failures("spread", [T0 + 3600 * (i + 1) for i in range(12)]))
    assert rows(ch, rule) == []
    assert [r["event_count"] for r in rows(ch, lt_rule)] == ["1"]
    insert(ch, failures("burst", [T0 + 20 * i for i in range(12)]))
    assert [r["event_count"] for r in rows(ch, rule)] == ["12"]
    assert rows(ch, lt_rule) == []


def test_first_and_last_event_bound_the_busiest_window(ch):
    """first_event and last_event are the first and last event of the busiest window, not of the
    user's whole history."""
    insert(ch, failures("u", [T0 - 86400, T0 + 100, T0 + 200, T0 + 300, T0 + 86400]))
    [row] = rows(ch, brute_force("{gte: 3}"))
    assert row["event_count"] == "3"
    assert row["first_event"] == datetime.fromtimestamp(T0 + 100, timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    assert row["last_event"] == datetime.fromtimestamp(T0 + 300, timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


@pytest.mark.parametrize("ts_type", list(TS_TYPES))
def test_timestamp_column_types(ts_type):
    """The window works on DateTime, DateTime64, ISO 8601 strings and Unix seconds."""
    s = chdb_session.Session()
    make_logs(s, ts_type)
    insert(s, failures("burst", [T0 + 20 * i for i in range(12)])
              + failures("spread", [T0 + 3600 * i for i in range(12)]))
    assert fired(s, brute_force("{gte: 10}"), "actor_user") == {"burst"}


def test_unreadable_string_timestamps_are_skipped():
    """A String timestamp that cannot be read as a time is skipped. It must not make the
    query fail for every group."""
    s = chdb_session.Session()
    make_logs(s, "String")
    insert(s, failures("burst", [T0 + 20 * i for i in range(12)])
              + failures("spread", [T0 + 3600 * i for i in range(12)]))
    s.query("INSERT INTO logs VALUES ('not a time', 'burst', 'FAILURE', '', NULL, NULL), "
            "('', 'spread', 'FAILURE', '', NULL, NULL)")
    assert fired(s, brute_force("{gte: 10}"), "actor_user") == {"burst"}


@pytest.mark.parametrize("ts_type", ["DateTime64(3)", "String", "Float64"])
def test_window_keeps_sub_second_precision(ts_type):
    """Two failures 1.5 seconds apart are not inside a 1-second timespan, even when they fall in
    consecutive whole seconds; two failures 0.4 seconds apart are."""
    s = chdb_session.Session()
    make_logs(s, ts_type)
    insert(s, failures("apart", [T0 + 0.2, T0 + 1.7]) + failures("close", [T0 + 0.8, T0 + 1.2]))
    assert fired(s, brute_force("{gte: 2}", timespan="1s"), "actor_user") == {"close"}


def test_temporal_ignores_unrelated_older_event(ch):
    """PowerShell then RDP 10 minutes apart must fire even if the host had an unrelated RDP connection
    two days earlier. Comparing the group's first and last event (max - min <= timespan) misses it."""
    insert(ch, [(T0 - 2 * 86400, "", "", "ws1", None, 3389),
                (T0, "", "", "ws1", PS, None),
                (T0 + 600, "", "", "ws1", None, 3389)])
    rule = CHAIN_BASE + """
title: Encoded PowerShell then RDP
status: test
correlation: {type: temporal, rules: [ps_exec, rdp_lat], group-by: [host], timespan: 2h}
"""
    assert fired(ch, rule, "host") == {"ws1"}


def test_value_count_ignores_values_spread_over_days(ch):
    """Five users failing on one host within 10 minutes must fire; five users a day apart must not."""
    data = [(T0 + 60 * i, f"u{i}", "FAILURE", "srv1", None, None) for i in range(5)]
    data += [(T0 + 86400 * i, f"u{i}", "FAILURE", "srv2", None, None) for i in range(5)]
    insert(ch, data)
    rule = AUTH_BASE + """
title: Password spray
status: test
correlation: {type: value_count, rules: [failed_logon], group-by: [host], timespan: 10m, condition: {field: actor_user, gte: 5}}
"""
    assert fired(ch, rule, "host") == {"srv1"}
