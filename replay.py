# Copyright (c) Meta Platforms, Inc. and affiliates.
#
# This source code is licensed under the MIT license found in the
# LICENSE file in the root directory of this source tree.

"""Verify and replay the frozen final-count certificate."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import stat
import sys
from collections.abc import Generator
from contextlib import contextmanager, ExitStack
from fractions import Fraction
from pathlib import Path
from typing import Any, NoReturn

MANIFEST = "TREE.json"
REFERENCE = "reference.json"
WORKFLOW = ".github/workflows/reader.yml"
FILES = (
    WORKFLOW,
    "CODE_OF_CONDUCT.md",
    "CONTRIBUTING.md",
    "LICENSE",
    "README.md",
    "dual.json",
    "primal.json",
    REFERENCE,
    "replay.py",
    "test_replay.py",
)
MAX_BYTES = 512 * 1024


def unique(pairs: list[tuple[str, object]]) -> dict[str, object]:
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key")
        obj[key] = value
    return obj


def reject_constant(_: str) -> NoReturn:
    raise ValueError("invalid JSON constant")


def decode(blob: bytes) -> Any:
    return json.loads(blob, object_pairs_hook=unique, parse_constant=reject_constant)


def digest(blob: bytes) -> str:
    return hashlib.sha256(blob).hexdigest()


@contextmanager
def directory(
    name: str, parent: int | None = None, *, require_mode: bool = False
) -> Generator[int, None, None]:
    fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
    try:
        if require_mode and stat.S_IMODE(os.fstat(fd).st_mode) != 0o755:
            raise ValueError(f"invalid workflow directory mode: {name}")
        yield fd
    finally:
        os.close(fd)


def read_file(fd: int, name: str) -> bytes:
    opened = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
    with os.fdopen(opened, "rb") as stream:
        before = os.fstat(opened)
        if (
            not stat.S_ISREG(before.st_mode)
            or stat.S_IMODE(before.st_mode) != 0o644
            or before.st_nlink != 1
            or not 0 < before.st_size <= MAX_BYTES
        ):
            raise ValueError(f"invalid file type, mode, link count, or size: {name}")
        blob = stream.read(MAX_BYTES + 1)
        if (
            len(blob) != before.st_size
            or os.fstat(opened).st_ctime_ns != before.st_ctime_ns
        ):
            raise ValueError(f"file changed while reading: {name}")
    return blob


def manifest_rows(blob: bytes) -> dict[str, tuple[int, str]]:
    obj = decode(blob)
    if (
        not isinstance(obj, dict)
        or set(obj) != {"schema", "files"}
        or type(obj["schema"]) is not int
        or obj["schema"] != 1
        or not isinstance(obj["files"], list)
        or len(obj["files"]) != len(FILES)
    ):
        raise ValueError("invalid manifest schema or file count")
    rows = {}
    for row in obj["files"]:
        if not isinstance(row, dict) or set(row) != {"path", "bytes", "sha256"}:
            raise ValueError("invalid manifest row")
        name, length, sha = row["path"], row["bytes"], row["sha256"]
        if (
            not isinstance(name, str)
            or name not in FILES
            or name in rows
            or type(length) is not int
            or not 0 < length <= MAX_BYTES
            or not isinstance(sha, str)
            or re.fullmatch(r"[0-9a-f]{64}", sha) is None
        ):
            raise ValueError("invalid or duplicate manifest member")
        rows[name] = (length, sha)
    if list(rows) != sorted(FILES):
        raise ValueError("manifest members are not in canonical order")
    return rows


def checked(fd: int, name: str, expected: tuple[int, str]) -> bytes:
    blob = read_file(fd, name)
    if (len(blob), digest(blob)) != expected:
        raise ValueError(f"manifest mismatch: {name}")
    return blob


def snapshot(root: Path, pin: str) -> tuple[bytes, dict[str, bytes]]:
    if ".." in root.parts:
        raise ValueError("parent traversal in reader path")
    absolute = root.absolute()
    with ExitStack() as stack:
        fd = stack.enter_context(directory(absolute.anchor))
        for part in absolute.parts[1:]:
            fd = stack.enter_context(directory(part, fd))
        manifest = read_file(fd, MANIFEST)
        if digest(manifest) != pin:
            raise ValueError("manifest does not match trusted pin")
        inventory = manifest_rows(manifest)
        flat = set(FILES) - {WORKFLOW}
        if set(os.listdir(fd)) != flat | {MANIFEST, ".github"}:
            raise ValueError("missing or undeclared top-level member")
        files = {name: checked(fd, name, inventory[name]) for name in sorted(flat)}
        with directory(".github", fd, require_mode=True) as gh:
            if set(os.listdir(gh)) != {"workflows"}:
                raise ValueError("unexpected workflow directory entry")
            with directory("workflows", gh, require_mode=True) as workflows:
                if set(os.listdir(workflows)) != {"reader.yml"}:
                    raise ValueError("unexpected workflow member")
                files[WORKFLOW] = checked(workflows, "reader.yml", inventory[WORKFLOW])
    return manifest, files


N = 101
DELTA = Fraction(1, 200)
ALPHA = Fraction(99, 100)
P_STAR = (1 + (N - 1) * DELTA) / N
FLOOR = ALPHA * P_STAR


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def exact(text: object) -> Fraction:
    if not isinstance(text, str) or not re.fullmatch(r"-?[0-9]{1,100}/[1-9][0-9]{0,99}", text):
        raise ValueError("invalid rational")
    value = Fraction(text)
    require(ratio(value) == text, "noncanonical rational")
    return value


def ratio(value: Fraction) -> str:
    return f"{value.numerator}/{value.denominator}"


def unpack(table: object, blocks: list[tuple[str, int]]) -> dict[str, list[list[Fraction]]]:
    if not isinstance(table, dict) or set(table) != {"values", *(name for name, _ in blocks)}:
        raise ValueError("unknown certificate fields")
    raw = table["values"]
    if not isinstance(raw, list) or not 0 < len(raw) <= 4 * N * N:
        raise ValueError("invalid rational table")
    values = [exact(text) for text in raw]
    require(len(set(values)) == len(values), "duplicate rational")
    result = {}
    seen: set[int] = set()
    for name, height in blocks:
        rows = table[name]
        if not isinstance(rows, list) or len(rows) != height:
            raise ValueError(f"invalid row count: {name}")
        matrix = []
        for row in rows:
            if not isinstance(row, list) or len(row) != (N - 1 if name in {"gam", "sig"} else N):
                raise ValueError(f"invalid row width: {name}")
            indices = []
            for i in row:
                if type(i) is not int or not 0 <= i < len(values):
                    raise ValueError("invalid rational index")
                indices.append(i)
            seen.update(indices)
            matrix.append([values[i] for i in indices])
        result[name] = matrix
    require(len(seen) == len(values), "unused rational")
    return result


def lower_bound(data: object) -> Fraction:
    vectors = ("w", "beta", "nu", "gam", "sig")
    d = unpack(data, [(k, 1) for k in vectors] + [("mu", N - 1), ("rho", N - 1)])
    w, beta, nu, gam, sig = (d[k][0] for k in vectors)
    mu, rho = d["mu"], d["rho"]
    require(sum(w) == 1 and min(w) >= 0 and min(beta) >= 0, "invalid truth weights or floor multipliers")
    for e in range(N - 1):
        require(min(mu[e]) >= 0 and max(mu[e]) <= gam[e], f"invalid forward dual caps: {e}")
        require(min(rho[e]) >= 0 and max(rho[e]) <= sig[e], f"invalid reverse dual caps: {e}")
    for i in range(N):
        for j in range(N):
            slack = w[i] * (j - i) ** 2 - nu[i] - (beta[i] if i == j else 0)
            if i:
                slack += mu[i - 1][j] - rho[i - 1][j]
            if i < N - 1:
                slack += rho[i][j] - mu[i][j]
            require(slack >= 0, f"negative dual slack: ({i}, {j})")
    return sum(nu, Fraction()) + FLOOR * sum(beta) - DELTA * (sum(gam) + sum(sig))


def channel(rows: list[list[Fraction]], floor: Fraction) -> dict[str, Fraction]:
    min_diag = min(row[i] for i, row in enumerate(rows))
    require(min_diag >= floor, "exactness floor violated")
    for i, row in enumerate(rows):
        require(min(row) >= 0 and sum(row) == 1, f"invalid probability row: {i}")
    forward = reverse = Fraction()
    for first, second in zip(rows, rows[1:]):
        diffs = [y - x for x, y in zip(first, second, strict=True)]
        forward = max(forward, sum((x for x in diffs if x > 0), Fraction()))
        reverse = max(reverse, sum((-x for x in diffs if x < 0), Fraction()))
    require(max(forward, reverse) <= DELTA, "adjacent total variation exceeded")
    return {
        "min_diag": min_diag,
        "forward": forward,
        "reverse": reverse,
        "risk": max(sum((x * (j - i) ** 2 for j, x in enumerate(row)), Fraction()) for i, row in enumerate(rows)),
    }


def baselines() -> tuple[dict[str, Fraction], dict[str, Fraction]]:
    exact_rows = [[(1 - DELTA) / N + (DELTA if i == j else 0) for j in range(N)] for i in range(N)]
    exact_stats = channel(exact_rows, P_STAR)
    n = N - 1
    mse_rows = [[Fraction()] * N for _ in range(N)]
    for i, row in enumerate(mse_rows):
        row[0], row[n // 2], row[n] = (n - i) * DELTA, 1 - n * DELTA, i * DELTA
    mse_stats = channel(mse_rows, Fraction())
    mse_lower_bound = (1 - n * DELTA) * n**2 / 4
    require(mse_stats["risk"] == mse_lower_bound, "unrestricted risk does not match overlap bound")
    return exact_stats, mse_stats


def replay(dual: object, primal: object) -> dict[str, str]:
    lb = lower_bound(dual)
    p = channel(unpack(primal, [("rows", N)])["rows"], FLOOR)
    exact_stats, mse_stats = baselines()
    r_star = mse_stats["risk"]
    threshold = Fraction(11, 10) * r_star
    require(threshold <= lb <= p["risk"], "threshold or weak duality failed")
    computed = {
        "n": Fraction(N - 1),
        "delta": DELTA,
        "p_star": P_STAR,
        "floor": FLOOR,
        "r_star": r_star,
        "threshold": threshold,
        "lower_bound": lb,
        "upper_bound": p["risk"],
        "witness_min_diag": p["min_diag"],
        "witness_max_forward": p["forward"],
        "witness_max_reverse": p["reverse"],
        "gap": p["risk"] - lb,
        "risk_ratio_lower": lb / r_star,
        "exactness_channel_risk": exact_stats["risk"],
    }
    return {key: ratio(value) for key, value in computed.items()}


def run(root: Path, pin: str, action: str) -> dict[str, object]:
    manifest, files = snapshot(root, pin)
    result: dict[str, object] = {"files": len(files) + 1, "manifest_sha256": digest(manifest)}
    if action == "replay":
        produced = replay(decode(files["dual.json"]), decode(files["primal.json"]))
        if produced != decode(files[REFERENCE]):
            raise ValueError("recomputed certificate report differs from the frozen report")
        result["certificate"] = produced
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("verify", "replay"))
    parser.add_argument("--manifest-sha256", required=True)
    args = parser.parse_args()
    try:
        print(json.dumps(run(Path.cwd(), args.manifest_sha256, args.action), indent=2, sort_keys=True))
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
