#!/usr/bin/env python3
"""Python half of the differential CBOR test (spec/review-draft0.md C6; docs/engineering.md, testing standard 9).

Reads the JSON report written by tools/cbordiff (core/cbor's verdict and decoded value per input), decodes every input
with cbor2 and compares. core/cbor is intentionally stricter than cbor2, so only two outcomes fail the check:

  * core/cbor accepts an input that cbor2 rejects, and
  * both accept, but the decoded values differ.

Inputs that core/cbor rejects and cbor2 accepts are expected; they are counted per core/cbor reason and every reason
must be one of the documented intentional restrictions (EXPLAINED). An unexplained reason is listed but does not fail
the check, because it can only make core/cbor stricter.

Usage: check.py REPORT.json [--max-list N]
Exit status: 0 no differences, 1 differences found, 2 usage or input error.
"""

import argparse
import collections
import io
import json
import struct
import sys

import cbor2

# Why core/cbor rejects inputs that cbor2 accepts. Keys are the reason categories of tools/cbordiff.
EXPLAINED = {
    "non-canonical": "input decodes but is not the RFC 8949 §4.2.1 deterministic encoding (non-minimal head, "
    "unsorted map keys, wider float than needed, undefined re-encoded as null, ...)",
    "tag": "tags are forbidden (TagsForbidden); cbor2 decodes them (datetime, bignum, CBORTag)",
    "indefinite-length": "indefinite-length strings, arrays and maps are forbidden",
    "duplicate-key": "duplicate map keys are rejected; cbor2 keeps the last value",
    "nan-inf": "NaN and infinities are rejected",
    "depth": "nesting is limited to 16 levels",
    "limit": "arrays are limited to 65536 elements and maps to 4096 pairs",
    "trailing-data": "data after the first item is rejected; cbor2.loads stops after the first item",
    "map-key-type": "the decoded key has no hashable Go type (integer below -2^63, array, map); the input is "
    "rejected rather than mis-decoded",
    "too-large": "inputs above cbor.MaxInput (16 MiB) are rejected",
    "type": "floats, map keys that are not text and simple values other than false, true and null are rejected at "
    "every depth (01 EN-1, EN-2, EN-3)",
}


class Rejected(Exception):
    pass


def decode(data):
    """Decode exactly one data item with cbor2; trailing bytes count as rejection (reported separately)."""
    fp = io.BytesIO(data)
    try:
        value = cbor2.CBORDecoder(fp).decode()
    except RecursionError as e:
        raise Rejected("recursion: " + str(e)) from None
    except Exception as e:  # noqa: BLE001 - any decoder exception is a rejection
        raise Rejected(type(e).__name__ + ": " + str(e)) from None
    if fp.tell() != len(data):
        raise Rejected("trailing data (cbor2.loads would accept the first item)")
    return value


def typed(v):
    """Convert a cbor2 value to the typed JSON form used by tools/cbordiff (see typed() in main.go)."""
    if v is None:
        return {"null": True}
    if v is cbor2.undefined:
        return {"undefined": True}
    if isinstance(v, bool):  # before int: bool is an int subclass
        return {"bool": v}
    if isinstance(v, int):
        return {"int": str(v)}
    if isinstance(v, float):
        return {"float": struct.pack(">d", v).hex()}
    if isinstance(v, (bytes, bytearray, memoryview)):
        return {"bytes": bytes(v).hex()}
    if isinstance(v, str):
        return {"text": v}
    if isinstance(v, cbor2.CBORSimpleValue):
        return {"simple": int(v.value)}
    if isinstance(v, cbor2.CBORTag):
        return {"tag": [str(v.tag), typed(v.value)]}
    if isinstance(v, (list, tuple)):
        return {"array": [typed(e) for e in v]}
    if hasattr(v, "items"):  # dict, frozendict
        return {"map": [[typed(k), typed(e)] for k, e in v.items()]}
    return {"other": type(v).__name__, "repr": repr(v)}


def canon(t):
    """Order map pairs by their key's JSON form so both sides compare independent of map iteration order."""
    if isinstance(t, dict):
        if "map" in t:
            pairs = [[canon(k), canon(e)] for k, e in t["map"]]
            pairs.sort(key=lambda p: json.dumps(p[0], sort_keys=True, ensure_ascii=False))
            return {"map": pairs}
        return {k: canon(e) for k, e in t.items()}
    if isinstance(t, list):
        return [canon(e) for e in t]
    return t


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("report")
    ap.add_argument("--max-list", type=int, default=25, help="differences listed per class")
    args = ap.parse_args()
    try:
        with open(args.report, encoding="utf-8") as f:
            report = json.load(f)
    except (OSError, ValueError) as e:
        print(f"check.py: cannot read report: {e}", file=sys.stderr)
        return 2

    sys.setrecursionlimit(max(sys.getrecursionlimit(), 10000))
    counts = collections.Counter()
    stricter = collections.Counter()
    unexplained = collections.Counter()
    accept_reject = []  # core/cbor accepts, cbor2 rejects (failure)
    mismatch = []  # both accept, values differ (failure)

    for case in report["cases"]:
        data = bytes.fromhex(case["hex"])
        try:
            py = typed(decode(data))
            py_ok, py_err = True, None
        except Rejected as e:
            py, py_ok, py_err = None, False, str(e)

        if case["accept"]:
            if not py_ok:
                counts["core accepts, cbor2 rejects"] += 1
                accept_reject.append((case, py_err))
                continue
            go_val = case.get("value")
            if go_val is None or canon(go_val) != canon(py):
                counts["both accept, values differ"] += 1
                mismatch.append((case, py))
                continue
            counts["both accept, same value"] += 1
        elif py_ok:
            counts["core rejects, cbor2 accepts (core stricter)"] += 1
            reason = case.get("reason", "other")
            stricter[reason] += 1
            if reason not in EXPLAINED:
                unexplained[reason] += 1
        else:
            counts["both reject"] += 1

    print(f"cbordiff: {report['count']} cases, cbor2 {version_of('cbor2')}")
    for k in ("both accept, same value", "both reject", "core rejects, cbor2 accepts (core stricter)",
              "core accepts, cbor2 rejects", "both accept, values differ"):
        print(f"  {k:46} {counts[k]:8}")
    if stricter:
        print("core stricter, by core/cbor reason:")
        for reason, n in stricter.most_common():
            print(f"  {reason:20} {n:8}  {EXPLAINED.get(reason, 'UNEXPLAINED: add an explanation or investigate')}")
    if unexplained:
        print("note: unexplained stricter reasons (not a failure):", dict(unexplained))
        for case in report["cases"]:
            if not case["accept"] and case.get("reason") in unexplained:
                print(f"    {case['origin']:14} {case['hex'][:64]}  {case.get('error', '')}")

    failed = False
    if accept_reject:
        failed = True
        print("FAIL: core/cbor accepts input that cbor2 rejects:")
        for case, err in accept_reject[: args.max_list]:
            print(f"    {case['origin']:14} {case['hex'][:96]}  cbor2: {err}")
    if mismatch:
        failed = True
        print("FAIL: decoded values differ:")
        for case, py in mismatch[: args.max_list]:
            print(f"    {case['origin']:14} {case['hex'][:96]}")
            go_val = json.dumps(case.get("value"), ensure_ascii=False)[:200]
            print(f"        core/cbor: {go_val} {case.get('error', '')}")
            print(f"        cbor2:     {json.dumps(py, ensure_ascii=False)[:200]}")
    print("cbordiff: FAIL" if failed else "cbordiff: OK")
    return 1 if failed else 0


def version_of(dist):
    try:
        from importlib.metadata import version

        return version(dist)
    except Exception:  # noqa: BLE001
        return "unknown"


if __name__ == "__main__":
    sys.exit(main())
