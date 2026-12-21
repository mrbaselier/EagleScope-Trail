"""product: filters: which products an endpoint runs, and at which versions.

Syntax, one condition per value:

    product:PHP              any version of PHP
    product:PHP>=7.4         PHP 7.4 or newer (compared by version parts)
    product:PHP<8            older than 8
    product:PHP=7.4          any 7.4.x (a shorter version matches its parts)
    product:PHP!=7.4         a PHP that is not 7.4.x
    product:!PHP             no PHP at all
    product:!PHP>=8          no PHP 8 or newer

Several values for the same product must hold on ONE software row, so
`product:PHP>=7.4 product:PHP<8` means "PHP between 7.4 and 8", not "a PHP
at least 7.4 and some other PHP below 8". Values for different products are
ANDed.

Rows come from the scan's software bill (`endpoint_components`) and from
re-checks' fingerprint and deep results (`endpoint_checks`). Names are
canonicalised through the aliases in config/components.yaml, so "php" and
"PHP" match and so does "Apache HTTP Server" written as "apache".

Only the leading numeric part of a version is compared. A version with no
number, such as "latest", matches `product:X` and `=` on its exact text, but
never a range. A range on an unversioned row never matches.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from eaglescope.config import DEFAULT_CONFIG_DIR
from eaglescope.ingest.components import _aliases, canonical_name
from eaglescope.query.versions import vkey, vprefix

_TERM = re.compile(
    r"^(?P<neg>!)?(?P<name>[^<>=!]+?)\s*"
    r"(?:(?P<op>>=|<=|!=|=|>|<)\s*(?P<ver>\S+))?$"
)
RANGE_OPS = (">=", "<=", ">", "<")

# Every software row an endpoint has, from either source. The re-check rows
# are the components inside each fingerprint or deep result.
_ROWS = """
    SELECT c.name AS name, c.version AS version, 'scan' AS source, NULL AS checked_at
      FROM endpoint_components c
     WHERE c.run_id = endpoints.run_id
       AND c.host = endpoints.host
       AND c.port = endpoints.port
    UNION ALL
    SELECT json_extract(je.value, '$.name'), json_extract(je.value, '$.version'),
           'recheck', ec.checked_at
      FROM endpoint_checks ec, json_each(ec.result_json, '$.components') je
     WHERE ec.endpoint_key = endpoints.endpoint_key
       AND ec.project_id = (SELECT project_id FROM runs WHERE id = endpoints.run_id)
       AND ec.technique IN ('fingerprint', 'deep')
"""


@dataclass(frozen=True)
class Term:
    name: str
    op: str
    version: str
    negate: bool


def parse_term(text: str) -> Term:
    """Parse one product value. Raises ValueError with a message for the user."""
    match = _TERM.match(str(text).strip())
    if not match:
        raise ValueError(f"product: {text!r} is not a product name with an optional version")
    name = match["name"].strip()
    op = match["op"] or ""
    version = (match["ver"] or "").strip()
    if not name:
        raise ValueError(f"product: {text!r} has no product name")
    if op and not version:
        raise ValueError(f"product: {text!r} has an operator but no version")
    if op in RANGE_OPS and not vkey(version):
        raise ValueError(f"product {name}: {version!r} is not a version to compare with")
    if op and op not in RANGE_OPS and op != "=" and op != "!=":
        raise ValueError(f"product: unknown operator in {text!r}")
    canonical = canonical_name(name, _aliases(str(DEFAULT_CONFIG_DIR)))
    return Term(name=canonical, op=op, version=version, negate=bool(match["neg"]))


def _condition(term: Term) -> tuple[str, list]:
    """One predicate over a software row `r` (columns name, version)."""
    params: list = []
    sql = "lower(r.name) = lower(?)"
    params.append(term.name)
    if not term.op:
        return sql, params
    if term.op in ("=", "!="):
        prefix = vprefix(term.version)
        if prefix:
            same = ("(lower(r.version) = lower(?) OR "
                    "(es_vkey(r.version) <> '' AND substr(es_vkey(r.version), 1, ?) = ?))")
            params += [term.version, len(prefix), prefix]
        else:
            same = "lower(r.version) = lower(?)"
            params += [term.version]
        sql += f" AND {same}" if term.op == "=" else f" AND NOT {same}"
        return sql, params
    sql += f" AND es_vkey(r.version) <> '' AND es_vkey(r.version) {term.op} es_vkey(?)"
    params.append(term.version)
    return sql, params


def compile_product(values: list) -> tuple[str, list]:
    """SQL for a list of product values. Raises ValueError on a bad value."""
    terms = [parse_term(v) for v in values if str(v).strip()]
    groups: dict[tuple[bool, str], list[Term]] = {}
    for term in terms:
        groups.setdefault((term.negate, term.name.lower()), []).append(term)

    clauses: list[str] = []
    params: list = []
    for (negate, _name), members in groups.items():
        conditions = [_condition(t) for t in members]
        inner = " AND ".join(sql for sql, _ in conditions)
        for _, p in conditions:
            params.extend(p)
        exists = f"EXISTS (SELECT 1 FROM ({_ROWS}) r WHERE {inner})"
        clauses.append(f"NOT {exists}" if negate else exists)
    return " AND ".join(clauses), params


# The same software rows, for one endpoint, with bound parameters: used to say
# which rows made a product match, so it needs no correlated outer query.
_ROWS_ONE = """
    SELECT c.name AS name, c.version AS version, 'scan' AS source, NULL AS checked_at
      FROM endpoint_components c
     WHERE c.run_id = ? AND c.host = ? AND c.port = ?
    UNION ALL
    SELECT json_extract(je.value, '$.name'), json_extract(je.value, '$.version'),
           'recheck', ec.checked_at
      FROM endpoint_checks ec, json_each(ec.result_json, '$.components') je
     WHERE ec.project_id = ? AND ec.endpoint_key = ? AND ec.technique IN ('fingerprint', 'deep')
"""


def matches(conn, run_id: int, project_id: int, endpoint_key: str, values: list) -> list[dict]:
    """The software rows that made one endpoint match the product values.

    Only positive values count: a negated product matches by being absent, so
    nothing is shown for it. Each row says whether it came from the scan or a
    re-check, and when the re-check ran.
    """
    host, _, port = endpoint_key.rpartition(":")
    try:
        port_num = int(port)
    except ValueError:
        return []
    terms = [parse_term(v) for v in values if str(v).strip()]
    groups: dict[str, list[Term]] = {}
    for term in terms:
        if not term.negate:
            groups.setdefault(term.name.lower(), []).append(term)

    found: list[dict] = []
    seen: set[tuple] = set()
    for members in groups.values():
        conditions = [_condition(t) for t in members]
        where = " AND ".join(sql for sql, _ in conditions)
        params: list = []
        for _, p in conditions:
            params.extend(p)
        sql = f"SELECT r.name, r.version, r.source, r.checked_at FROM ({_ROWS_ONE}) r WHERE {where}"
        bound = [run_id, host, port_num, project_id, endpoint_key] + params
        for row in conn.execute(sql, bound):
            key = (row["name"], row["version"], row["source"], row["checked_at"])
            if key not in seen:
                seen.add(key)
                found.append({"name": row["name"], "version": row["version"],
                              "source": row["source"], "checked_at": row["checked_at"]})
    return found


def coverage(conn, run_id: int) -> dict:
    """How many endpoints in the run have any software evidence at all.

    An endpoint without evidence cannot match a product, and it does match
    `product:!X`. The UI and CLI say so, so an empty result is not read as
    "no such software".
    """
    total = conn.execute("SELECT COUNT(*) FROM endpoints WHERE run_id = ?",
                         (run_id,)).fetchone()[0]
    with_evidence = conn.execute(
        """SELECT COUNT(*) FROM endpoints e
            WHERE e.run_id = ?
              AND (EXISTS (SELECT 1 FROM endpoint_components c
                            WHERE c.run_id = e.run_id AND c.host = e.host AND c.port = e.port)
                   OR EXISTS (SELECT 1 FROM endpoint_checks ec
                               WHERE ec.project_id = (SELECT project_id FROM runs WHERE id = e.run_id)
                                 AND ec.endpoint_key = e.endpoint_key
                                 AND ec.technique IN ('fingerprint', 'deep')
                                 AND json_array_length(ec.result_json, '$.components') > 0))""",
        (run_id,)).fetchone()[0]
    return {"with_software": with_evidence, "total": total}


def names(conn, run_id: int, project_id: int, limit: int = 500) -> list[dict]:
    """Every product on the run, with how many endpoints run it. For suggestions."""
    rows = conn.execute(
        """SELECT MAX(name) AS name, COUNT(DISTINCT endpoint) AS count FROM (
               SELECT c.name AS name, c.host || ':' || c.port AS endpoint
                 FROM endpoint_components c WHERE c.run_id = ?
               UNION ALL
               SELECT json_extract(je.value, '$.name'), ec.endpoint_key
                 FROM endpoint_checks ec, json_each(ec.result_json, '$.components') je
                WHERE ec.project_id = ? AND ec.technique IN ('fingerprint', 'deep')
           ) WHERE name IS NOT NULL AND name != ''
           GROUP BY lower(name) ORDER BY count DESC, name LIMIT ?""",
        (run_id, project_id, limit)).fetchall()
    return [{"name": r["name"], "count": r["count"]} for r in rows]
