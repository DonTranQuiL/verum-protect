#!/usr/bin/env python3
"""AEGIS monthly review re-check (read-only).

Reads pending/needs_review.txt and, for every line whose disposition is
"review" and that carries a SHA-256, asks CIRCL hashlookup first. Only
hashes CIRCL does not know get ONE VirusTotal lookup (VIRUSTOTAL_API_KEY),
with at least VT_INTERVAL seconds between VirusTotal calls (free API:
4 lookups/minute).

Writes a Markdown table to the job summary (GITHUB_STEP_SUMMARY) and a
JSON report. Never edits, commits or promotes anything: a human decides.
Standard library only.
"""

from __future__ import annotations

import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
QUEUE = ROOT / "pending" / "needs_review.txt"
UA = "AEGIS-Verum-Protect-Monthly-Review-Recheck"
VT_INTERVAL = float(os.environ.get("AEGIS_VT_MIN_INTERVAL_SECONDS", "16"))
MAX_VT = int(os.environ.get("AEGIS_MONTHLY_MAX_VT_LOOKUPS", "40"))


def get_json(url: str, headers: dict) -> tuple[int | None, dict | None, str]:
    req = urllib.request.Request(url, headers={"User-Agent": UA, "accept": "application/json", **headers})
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8") or "{}"), ""
    except urllib.error.HTTPError as exc:
        return exc.code, None, f"HTTP {exc.code}"
    except Exception as exc:  # network error, bad JSON
        return None, None, str(exc)[:120]


def review_lines() -> list[dict]:
    rows = []
    if not QUEUE.exists():
        return rows
    for number, raw in enumerate(QUEUE.read_text(encoding="utf-8").splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = [p.strip() for p in line.rsplit("|", 2)]
        if len(parts) != 3:
            continue
        feed, disposition, reason = parts
        if disposition.lower() != "review":
            continue
        name, _, digest = feed.partition("|")
        if not digest:
            name, digest = "", feed
        digest = digest.strip().lower()
        rows.append({
            "line": number,
            "name": name.strip(),
            "sha256": digest if len(digest) == 64 and all(c in "0123456789abcdef" for c in digest) else "",
            "reason": reason,
        })
    return rows


def main() -> int:
    rows = review_lines()
    vt_key = os.environ.get("VIRUSTOTAL_API_KEY", "").strip()
    vt_used = 0
    last_vt = 0.0
    seen: dict[str, dict] = {}

    for row in rows:
        sha = row["sha256"]
        row.update(circl="", vt="", verdict="")
        if not sha:
            row["verdict"] = "no SHA-256 - keep in review"
            continue
        if sha in seen:
            row.update({k: seen[sha][k] for k in ("circl", "vt", "verdict")})
            continue

        status, body, err = get_json(
            "https://hashlookup.circl.lu/lookup/sha256/" + urllib.parse.quote(sha), {}
        )
        time.sleep(0.5)
        if status == 200 and body:
            known_bad = str(body.get("KnownMalicious", "")).strip()
            fname = body.get("FileName", "")
            row["circl"] = f"known ({body.get('source', '?')}, trust {body.get('hashlookup:trust', '?')}{', ' + fname if fname else ''})"
            if known_bad:
                row["circl"] += f", KnownMalicious: {known_bad}"
                row["verdict"] = "CIRCL flags KnownMalicious - keep rejected"
            else:
                row["verdict"] = "CIRCL knows this hash - likely false positive, human confirms"
        elif status == 404:
            row["circl"] = "not found"
            if not vt_key:
                row["vt"] = "skipped (no key)"
                row["verdict"] = "unknown - keep in review"
            elif vt_used >= MAX_VT:
                row["vt"] = "skipped (monthly cap)"
                row["verdict"] = "not checked - keep in review"
            else:
                wait = VT_INTERVAL - (time.monotonic() - last_vt)
                if last_vt and wait > 0:
                    time.sleep(wait)
                vstatus, vbody, verr = get_json(
                    "https://www.virustotal.com/api/v3/files/" + urllib.parse.quote(sha),
                    {"x-apikey": vt_key},
                )
                last_vt = time.monotonic()
                vt_used += 1
                if vstatus == 200 and vbody:
                    stats = (((vbody.get("data") or {}).get("attributes") or {}).get("last_analysis_stats") or {})
                    mal = int(stats.get("malicious", 0) or 0)
                    sus = int(stats.get("suspicious", 0) or 0)
                    total = sum(int(v or 0) for v in stats.values())
                    row["vt"] = f"{mal} malicious / {sus} suspicious of {total}"
                    if mal == 0 and sus == 0 and total > 0:
                        row["verdict"] = "VT 0 detections - possible false positive, human confirms"
                    elif mal + sus <= 2:
                        row["verdict"] = "low VT detections - keep in review"
                    else:
                        row["verdict"] = "VT detections - likely malicious, keep rejected"
                elif vstatus == 404:
                    row["vt"] = "not found"
                    row["verdict"] = "unknown to CIRCL and VT - keep in review"
                else:
                    row["vt"] = f"error ({verr or vstatus})"
                    row["verdict"] = "not checked - keep in review"
        else:
            row["circl"] = f"error ({err or status})"
            row["verdict"] = "not checked - keep in review"
        seen[sha] = row

    def cell(text: str) -> str:
        return str(text).replace("|", "/").replace("\n", " ")

    out = [
        "## AEGIS monthly review re-check (read-only)",
        "",
        f"Review lines checked: {len(rows)}. VirusTotal lookups used: {vt_used}.",
        "",
        "Nothing was changed or promoted. A human decides what to do with each line.",
        "",
        "| line | name | sha256 | CIRCL | VirusTotal | suggestion |",
        "|---|---|---|---|---|---|",
    ]
    for row in rows:
        out.append(
            f"| {row['line']} | {cell(row['name'])} | {row['sha256'] or '-'} | "
            f"{cell(row['circl'])} | {cell(row['vt'] or '-')} | {cell(row['verdict'])} |"
        )
    text = "\n".join(out) + "\n"
    print(text)
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as fh:
            fh.write(text)
    report = os.environ.get("AEGIS_REPORT_PATH")
    if report:
        Path(report).write_text(json.dumps({"vt_lookups": vt_used, "rows": rows}, indent=2), encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
