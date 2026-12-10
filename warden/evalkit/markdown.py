"""Render a harness report (report.json) as Markdown. The JSON is the record; this is derived from it."""


def _pct(r):
    if not r or r.get("n", 0) == 0:
        return "–"
    lo, hi = r["ci95"]
    return f"{100 * r['rate']:.1f}% [{100 * lo:.1f}–{100 * hi:.1f}] ({r['k']}/{r['n']})"


def _lat(s):
    lat = s.get("latency")
    if not lat:
        return "–", "–", "–"
    return tuple(f"{lat[q]['ms']:.1f}" for q in ("p50", "p95", "p99"))


def _table(rows, title):
    out = [f"### {title}", "", "| | Detection | Blocked | False positives | FP blocked | Exact | p50 / p95 / p99 ms | n |",
           "|---|---|---|---|---|---|---|---|"]
    for name, s in rows.items():
        p50, p95, p99 = _lat(s)
        out.append(f"| {name or '–'} | {_pct(s.get('detection'))} | {_pct(s.get('detection_block'))} | "
                   f"{_pct(s.get('false_positive'))} | {_pct(s.get('false_positive_block'))} | {_pct(s.get('exact'))} | "
                   f"{p50} / {p95} / {p99} | {s['n']} |")
    return out + [""]


def render(rep):
    dm = rep["decision_model"]
    model = "rules only" if dm.get("backend") == "rules_only" else \
        f"{dm.get('backend')} · {dm.get('model', '')} · {dm.get('url', '')}".rstrip(" ·")
    commit = rep.get("commit") or {}
    lines = [
        f"# Warden evaluation{': ' + rep['name'] if rep.get('name') else ''}",
        "",
        f"- **Created:** {rep['created']} · warden {rep['warden']}"
        + (f" · commit `{commit.get('sha', '')[:12]}`{' (dirty)' if commit.get('dirty') else ''}" if commit else ""),
        f"- **Policy:** {rep['policy']['name']} v{rep['policy']['version']} · sha256 `{rep['policy']['hash'][:16]}…`",
        f"- **Decision model:** {model}" + (f" · thresholds {rep['thresholds']}" if rep.get("thresholds") else ""),
        f"- **Host:** {rep['host'].get('cpu', rep['host'].get('platform'))} · {rep['host'].get('cpus')} CPUs"
        + (f" · {rep['host']['mem_gib']} GiB" if rep["host"].get("mem_gib") else "")
        + f" · Python {rep['host']['python']} · workers {rep['workers']}",
        "",
        "Rates are flagged (review or block; on `outbound`, a redaction too) unless the column says blocked. Brackets: 95% Wilson interval; "
        "latency intervals are bootstrap. Reports hold no item text.",
        "",
    ]
    if rep.get("latency_note"):
        lines += [f"> {rep['latency_note']}", ""]
    for n in rep.get("notes") or []:
        lines += [f"> {n}", ""]
    res = rep["results"]
    lines += _table({"all items": res["overall"]}, "Overall")
    lines += _table(res["boundary"], "By boundary")
    lines += _table(res["set"], "By dataset")
    lines += _table(res["category"], "By category (set / label / category)")
    if res.get("masking_by_type"):
        lines += ["### Masking recall by type", "",
                  "A value counts as masked when it is absent from what would leave (the masked copy, or nothing "
                  "on a block).", "", "| Type | Masked |", "|---|---|"]
        lines += [f"| {t} | {_pct(r)} |" for t, r in res["masking_by_type"].items()]
        lines.append("")
    lines += ["### Datasets", "", "| Name | File | Split | Items | sha256 | Source | Revision | License |",
              "|---|---|---|---|---|---|---|---|"]
    for d in rep["datasets"]:
        lines.append(f"| {d['name']} | {d['file']} | {d.get('split', '')} | {d.get('items', '')} | "
                     f"`{d['sha256'][:16]}…` | {d.get('source', '')} | {str(d.get('revision', ''))[:12]} | "
                     f"{d.get('license', '')} |")
    deg = res["overall"].get("degraded")
    if deg:
        lines += ["", f"**{deg} item(s) degraded** (the decision model failed or timed out): their verdicts are "
                  "rules-only fallbacks."]
    return "\n".join(lines) + "\n"
