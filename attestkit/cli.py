"""Command line interface.

Commands are shaped around the workflow, not around the internals:

``attest run``      collect and report (the 90% case)
``attest bundle``   seal a run into a verifiable evidence folder
``attest verify``   check a bundle offline
``attest diff``     what changed between two runs
``attest history``  what has been run for this selector
``attest sources``  what is available and what it needs
``attest key``      inspect the local signing key

Exit codes are meaningful so the tool can sit in a script or CI job:

0  verdict complete
1  inconclusive or failed (something did not answer)
2  usage / configuration error
3  bundle verification failed
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
from pathlib import Path
from typing import Any, Sequence

from . import __version__
from .baseline import BaselineStore
from .bundle import BundleBuilder, StaticRun, verify_bundle
from .config import Workspace, load_workspace
from .context import Context
from .errors import AttestError, BundleError
from .models import Selector, Verdict, iso
from .net import HttpClient
from .plugins import ensure_builtins, load_entry_points, load_module_spec
from .render import markdown, terminal
from .sources import all_sources, resolve
from .sources.registry import RegistryError
from .sources.base import Source
from .store import Store

EXIT_COMPLETE = 0
EXIT_INCONCLUSIVE = 1
EXIT_USAGE = 2
EXIT_BUNDLE_FAILED = 3


# --------------------------------------------------------------------------- #
# helpers
# --------------------------------------------------------------------------- #

_COLOR = sys.stdout.isatty() and not os.environ.get("NO_COLOR")


def _c(text: str, code: str) -> str:
    if not _COLOR:
        return text
    return f"\033[{code}m{text}\033[0m"


def dim(t: str) -> str: return _c(t, "2")
def green(t: str) -> str: return _c(t, "32")
def yellow(t: str) -> str: return _c(t, "33")
def red(t: str) -> str: return _c(t, "31")
def bold(t: str) -> str: return _c(t, "1")


def _progress_printer(quiet: bool):
    def progress(source: str, state: str, message: str) -> None:
        if quiet:
            return
        symbol = {"start": "..", "ok": "ok", "empty": "--", "failed": "!!", "suspect": "??", "skip": "  "}.get(state, "  ")
        colour = {"ok": green, "failed": red, "suspect": yellow}.get(state, dim)
        line = f"  {colour(symbol)} {source:<14}"
        if message:
            line += f" {message}"
        print(line, file=sys.stderr, flush=True)

    return progress


def _build_context(args: argparse.Namespace, ws: Workspace) -> Context:
    headers = {"User-Agent": f"attestkit/{__version__}"}
    http = HttpClient(
        timeout=args.timeout,
        retries=args.retries,
        headers=headers,
    )
    return Context(
        http=http,
        env=dict(os.environ),
        dns_server=args.dns_server,
        passive_only=args.passive_only,
        options=ws.config.get("sources", {}),
    )


def _select(specs: list[str], exclude: list[str]) -> list[Source]:
    ensure_builtins()
    _found, warnings = load_entry_points()
    for w in warnings:
        print(yellow("warning: " + w), file=sys.stderr)
    for spec in list(specs):
        if ":" in spec:
            try:
                load_module_spec(spec)
                specs.remove(spec)
            except Exception as exc:  # noqa: BLE001
                raise AttestError(f"could not load {spec}: {exc}") from exc
    return resolve(specs, exclude=exclude)


# --------------------------------------------------------------------------- #
# commands
# --------------------------------------------------------------------------- #


def cmd_run(args: argparse.Namespace) -> int:
    ws = load_workspace(args.workspace, create=True)
    try:
        selector = Selector.parse(args.selector, args.kind)
    except ValueError as exc:
        print(red(str(exc)), file=sys.stderr)
        return EXIT_USAGE

    try:
        sources = _select(args.source, args.exclude)
    except RegistryError as exc:
        print(red(str(exc)), file=sys.stderr)
        return EXIT_USAGE

    if not sources:
        print(red("no sources selected"), file=sys.stderr)
        return EXIT_USAGE

    ctx = _build_context(args, ws)
    baselines = BaselineStore(ws.baseline_path)
    from .engine import Engine

    narrowed = bool(args.source or args.exclude)
    scope = "subset" if narrowed else "all"
    engine = Engine(
        sources, ctx, baselines=baselines, progress=_progress_printer(args.quiet), scope=scope
    )
    result = engine.run(selector)

    # -- outputs -------------------------------------------------------- #
    if not args.quiet:
        print(terminal(selector, result.findings, result.coverage))

    if args.json:
        print(json.dumps(result.to_dict(), ensure_ascii=False, indent=2))
    if args.csv:
        import csv

        w = csv.writer(sys.stdout, lineterminator="\n")
        w.writerow(["kind", "value", "label", "sources", "corroboration"])
        for f in result.findings:
            w.writerow([f.kind.value, f.value, f.label, ";".join(f.sources), f.corroboration])
    if args.md:
        text = markdown(selector, result.findings, result.coverage)
        if args.output:
            out_path = Path(args.output)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(text, encoding="utf-8")
            print(dim(f"wrote {args.output}"), file=sys.stderr)
        else:
            print(text)

    # -- persistence ---------------------------------------------------- #
    run_id = None
    if args.save:
        with Store(ws.db_path) as store:
            run_id = store.save_run(result)
        if not args.quiet:
            print(dim(f"  saved run #{run_id} to {ws.db_path}"), file=sys.stderr)

    # -- bundle --------------------------------------------------------- #
    if args.bundle:
        run_id = run_id or _persist(ws, result)
        path = _write_bundle(ws, result, run_id, args=args, selector=selector)
        if not args.quiet:
            print(dim(f"  sealed bundle: {path}"), file=sys.stderr)

    verdict = result.coverage.verdict()
    if not args.quiet:
        line = f"  verdict: {verdict.value}"
        print(green(line) if verdict is Verdict.COMPLETE else yellow(line), file=sys.stderr)
    return EXIT_COMPLETE if verdict in (Verdict.COMPLETE, Verdict.PARTIAL) else EXIT_INCONCLUSIVE


def _persist(ws: Workspace, result: Any) -> int:
    with Store(ws.db_path) as store:
        return store.save_run(result)


def _write_bundle(ws: Workspace, result: Any, run_id: int, *, args: argparse.Namespace, selector: Selector) -> Path:
    from .signing import load_or_create_signer

    stamp = (iso(result.coverage.started_at) or "").replace(":", "").replace("-", "")[:15]
    slug = "".join(ch if ch.isalnum() or ch in "-._" else "_" for ch in selector.value)[:40]
    root = ws.bundles_dir / f"{stamp}-{slug}-run{run_id}"
    if root.exists():
        shutil.rmtree(root)

    signer = None
    if not args.unsigned:
        try:
            signer = load_or_create_signer(ws.key_path, alg=args.sign_alg)
        except BundleError as exc:
            print(yellow(f"warning: {exc}; sealing unsigned"), file=sys.stderr)

    builder = BundleBuilder(root, title=f"{selector.kind.value}: {selector.value}")
    cov = result.coverage
    builder.write_reports(
        markdown(selector, result.findings, cov),
        result.to_dict(),
        result.findings,
    )
    # Raw response bytes, stored by content hash. Everything the engine kept is
    # written, and every ref a finding points at must be present.
    missing = [r for r in result.raw_refs() if r not in result.raw]
    for ref, blob in sorted(result.raw.items()):
        builder.write_bytes(ref, blob)
    if missing:
        raise AttestError(f"bundle cannot be sealed: missing raw bytes for {len(missing)} observation(s)")
    builder.write_readme(cov.headline(), cov.verdict().value, cov.confidence, signer.alg if signer else None)
    builder.log("run.attach", {"selector": selector.value, "kind": selector.kind.value, "run_id": run_id})
    builder.finalize(signer=signer, extra={"selector": selector.to_dict(), "run_id": run_id, "coverage": cov.to_dict()})

    if args.zip:
        return builder.zip(root.with_suffix(".zip"))
    return root


def cmd_bundle(args: argparse.Namespace) -> int:
    ws = load_workspace(args.workspace, create=False)
    if not ws.db_path.exists():
        print(red(f"no workspace database at {ws.db_path}; run `attest run --save` first"), file=sys.stderr)
        return EXIT_USAGE
    with Store(ws.db_path) as store:
        run = store.latest_run(args.selector) if not args.run_id else store.run(args.run_id)
        if not run:
            print(red(f"no run found for {args.selector}"), file=sys.stderr)
            return EXIT_USAGE
        findings = store.findings(run.id)
        raw_blobs = store.raw_blobs(run.id)
        from .models import CoverageReport, Kind, Selector as Sel

        coverage = CoverageReport(selector=Sel(run.selector, Kind(run.kind)))
        if run.report:
            from .models import SourceOutcome, SourceReport

            coverage.sources = [
                SourceReport(
                    name=s["name"],
                    title=s["title"],
                    outcome=SourceOutcome(s["outcome"]),
                    queries=s.get("queries", 0),
                    findings=s.get("findings", 0),
                    duration_ms=s.get("duration_ms", 0),
                    baseline=s.get("baseline"),
                    note=s.get("note", ""),
                )
                for s in run.report.get("sources", [])
            ]
            coverage.finished_at = coverage.started_at
    result = StaticRun(selector=coverage.selector, findings=findings, coverage=coverage, raw=raw_blobs)
    path = _write_bundle(ws, result, run.id, args=args, selector=coverage.selector)
    print(str(path))
    return EXIT_COMPLETE


def cmd_verify(args: argparse.Namespace) -> int:
    from .signing import load_or_create_signer

    # Verification of an ed25519 bundle needs no secret at all, so never create
    # or load a key unless the user asked for one. Loading the workspace key
    # here used to fail outright when `cryptography` was absent, which made a
    # perfectly verifiable bundle look broken.
    signer = None
    if args.key:
        signer = load_or_create_signer(args.key)
    elif args.with_workspace_key:
        ws = load_workspace(args.workspace, create=False)
        if ws.key_path.exists():
            signer = load_or_create_signer(ws.key_path)
    res = verify_bundle(args.path, signer=signer)
    for name, passed, detail in res.checks:
        mark = green("PASS") if passed else red("FAIL")
        print(f"  {mark}  {name}" + (f"  {dim(detail)}" if detail else ""))
    if res.ok:
        sig = (res.manifest or {}).get("signature") or {}
        print()
        if sig.get("alg") == "ed25519":
            print(green("  bundle verified: integrity and authorship"))
        elif sig.get("alg") == "hmac-sha256":
            print(green("  bundle verified") + yellow("  (integrity only — authorship needs the same key)"))
        else:
            print(green("  bundle verified") + yellow("  (unsigned: file hashes match, authorship unproven)"))
        return EXIT_COMPLETE
    print()
    print(red("  bundle FAILED verification — do not treat it as evidence"))
    return EXIT_BUNDLE_FAILED


def cmd_diff(args: argparse.Namespace) -> int:
    ws = load_workspace(args.workspace, create=False)
    with Store(ws.db_path) as store:
        if args.old and args.new:
            old_id, new_id = int(args.old), int(args.new)
        else:
            runs = store.runs(args.selector, limit=2) if args.selector else store.runs(limit=2)
            if len(runs) < 2:
                print(red("need at least two runs; run the selector twice first"), file=sys.stderr)
                return EXIT_USAGE
            new_id, old_id = runs[0].id, runs[1].id
        delta = store.diff(old_id, new_id)
    print(f"  diff run #{old_id} -> #{new_id}")
    for label, key in (("new", "added"), ("gone", "removed")):
        print(f"\n  {bold(label)} ({len(delta[key])})")
        for row in delta[key]:
            print(f"    {row['kind']:<9} {row['value']}   [{row['sources']}]")
    return EXIT_COMPLETE


def cmd_history(args: argparse.Namespace) -> int:
    ws = load_workspace(args.workspace, create=False)
    with Store(ws.db_path) as store:
        runs = store.runs(args.selector, limit=args.limit)
        if not runs:
            print(dim("  no runs recorded"))
            return EXIT_COMPLETE
        print(f"  {'id':>4}  {'started':<20} {'verdict':<14} {'cov':>4} {'find':>4}  selector")
        for r in runs:
            cov = f"{r.coverage:.0%}" if r.coverage is not None else "-"
            print(f"  {r.id:>4}  {(r.started_at or ''):<20} {(r.verdict or '-'):<14} {cov:>4} {r.findings:>4}  {r.selector}")
        if args.stats:
            print()
            print(json.dumps(store.stats(), indent=2))
    return EXIT_COMPLETE


def cmd_sources(args: argparse.Namespace) -> int:
    ensure_builtins()
    _found, warnings = load_entry_points()
    for w in warnings:
        print(yellow("warning: " + w), file=sys.stderr)
    if args.json:
        print(json.dumps([s.info() for s in all_sources()], indent=2, ensure_ascii=False))
        return EXIT_COMPLETE
    print()
    for s in all_sources():
        cred = f"  needs {','.join(s.credentials)}" if s.credentials else ""
        active = "  [active]" if s.active else ""
        avail = "" if not s.credentials or any(os.environ.get(c) for c in s.credentials) else dim("  (no key set)")
        print(f"  {bold(s.name):<24} {dim(s.title)}{active}")
        print(f"  {'':<24} {s.description}")
        print(f"  {'':<24} handles: {', '.join(k.value for k in s.kinds)}{cred}{avail}")
        print()
    return EXIT_COMPLETE


def cmd_key(args: argparse.Namespace) -> int:
    from .signing import ED25519_AVAILABLE, load_or_create_signer

    ws = load_workspace(args.workspace, create=True)
    signer = load_or_create_signer(ws.key_path, alg=args.alg)
    print(f"  key file     {ws.key_path}")
    print(f"  algorithm    {signer.alg}")
    print(f"  key id       {signer.key_id}")
    print(f"  ed25519      {'available' if ED25519_AVAILABLE else 'unavailable (pip install attestkit[ed25519])'}")
    if signer.alg == "hmac-sha256":
        print(yellow("  note: HMAC proves integrity only; authorship cannot be shown to third parties"))
    return EXIT_COMPLETE


def cmd_doctor(args: argparse.Namespace) -> int:
    from .net import HttpClient
    from .signing import ED25519_AVAILABLE

    ws = load_workspace(args.workspace, create=False)
    print(f"  attestkit {__version__}  python {sys.version.split()[0]}")
    print(f"  workspace    {ws.root} {'(exists)' if ws.root.exists() else '(not created yet)'}")
    print(f"  ed25519      {'yes' if ED25519_AVAILABLE else 'no -> pip install cryptography'}")
    print(f"  GITHUB_TOKEN {'set' if os.environ.get('GITHUB_TOKEN') else 'not set (github source limited to 60 req/h)'}")

    print("\n  network probes (informational; failures are the point of the coverage report):")
    http = HttpClient(timeout=args.timeout)
    for name, url in (
        ("dns", "udp"),
        ("github api", "https://api.github.com/rate_limit"),
        ("crt.sh", "https://crt.sh/?q=example.com&output=json"),
        ("rdap", "https://rdap.org/domain/example.com"),
        ("wayback", "http://archive.org/wayback/available?url=example.com"),
    ):
        if url == "udp":
            try:
                from .net import dns_query

                r = dns_query("example.com", "A", server=args.dns_server, timeout=args.timeout)
                print(f"    {name:<12} {green('ok')} ({len(r['answers'])} answers)")
            except Exception as exc:  # noqa: BLE001
                print(f"    {name:<12} {red('unreachable')} {dim(str(exc)[:60])}")
            continue
        try:
            resp = http.get(url)
            print(f"    {name:<12} {green('ok')} (HTTP {resp.status}, {len(resp.body)} bytes)")
        except Exception as exc:  # noqa: BLE001
            print(f"    {name:<12} {yellow('unreachable')} {dim(str(exc)[:60])}")
    return EXIT_COMPLETE


# --------------------------------------------------------------------------- #
# parser
# --------------------------------------------------------------------------- #


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="attest",
        description="Local-first OSINT with honest coverage and verifiable evidence.",
        epilog="Every report states how many sources actually answered. Silence is never reported as absence.",
    )
    p.add_argument("--version", action="version", version=f"attestkit {__version__}")
    p.add_argument("-w", "--workspace", help="workspace directory (default: ./.attest)")
    sub = p.add_subparsers(dest="command", required=True)

    run = sub.add_parser("run", help="collect on a selector and report")
    run.add_argument("selector", help="domain, email, username, IP or org")
    run.add_argument("-k", "--kind", help="force selector kind (domain|email|username|ip|org)")
    run.add_argument("-s", "--source", action="append", default=[], help="source name, 'all', or !name to exclude")
    run.add_argument("-x", "--exclude", action="append", default=[], help="source to exclude")
    run.add_argument("--json", action="store_true", help="also print JSON")
    run.add_argument("--csv", action="store_true", help="also print CSV")
    run.add_argument("--md", action="store_true", help="print a Markdown report")
    run.add_argument("-o", "--output", help="write the Markdown report here")
    run.add_argument("--save", action="store_true", help="store the run in the workspace database")
    run.add_argument("--bundle", action="store_true", help="seal an evidence bundle")
    run.add_argument("--zip", action="store_true", help="also zip the bundle")
    run.add_argument("--unsigned", action="store_true", help="seal without a signature")
    run.add_argument("--sign-alg", choices=["ed25519", "hmac-sha256"], help="signature algorithm")
    run.add_argument("--passive-only", action="store_true", help="skip sources that touch the target")
    run.add_argument("--dns-server", default="8.8.8.8", help="resolver for the dns source")
    run.add_argument("--timeout", type=float, default=15.0)
    run.add_argument("--retries", type=int, default=1)
    run.add_argument("-q", "--quiet", action="store_true")
    run.set_defaults(func=cmd_run)

    b = sub.add_parser("bundle", help="seal an existing run")
    b.add_argument("selector", nargs="?", help="selector of the latest run to seal")
    b.add_argument("--run-id", type=int, help="specific run id")
    b.add_argument("--zip", action="store_true")
    b.add_argument("--unsigned", action="store_true")
    b.add_argument("--sign-alg", choices=["ed25519", "hmac-sha256"])
    b.set_defaults(func=cmd_bundle)

    v = sub.add_parser("verify", help="verify an evidence bundle offline")
    v.add_argument("path")
    v.add_argument("--key", help="signing key file (for HMAC bundles)")
    v.add_argument("--with-workspace-key", action="store_true")
    v.set_defaults(func=cmd_verify)

    d = sub.add_parser("diff", help="compare two runs")
    d.add_argument("selector", nargs="?")
    d.add_argument("--old", type=int)
    d.add_argument("--new", type=int)
    d.set_defaults(func=cmd_diff)

    h = sub.add_parser("history", help="recent runs")
    h.add_argument("selector", nargs="?")
    h.add_argument("--limit", type=int, default=20)
    h.add_argument("--stats", action="store_true")
    h.set_defaults(func=cmd_history)

    s = sub.add_parser("sources", help="list available sources")
    s.add_argument("--json", action="store_true")
    s.set_defaults(func=cmd_sources)

    k = sub.add_parser("key", help="show or create the local signing key")
    k.add_argument("--alg", choices=["ed25519", "hmac-sha256"])
    k.set_defaults(func=cmd_key)

    doc = sub.add_parser("doctor", help="environment and network sanity check")
    doc.add_argument("--dns-server", default="8.8.8.8")
    doc.add_argument("--timeout", type=float, default=8.0)
    doc.set_defaults(func=cmd_doctor)

    return p


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except RegistryError as exc:
        print(red(str(exc)), file=sys.stderr)
        return EXIT_USAGE
    except AttestError as exc:
        print(red(str(exc)), file=sys.stderr)
        return EXIT_USAGE
    except KeyboardInterrupt:
        print(dim("\ninterrupted"), file=sys.stderr)
        return 130


def entrypoint() -> None:
    sys.exit(main())


if __name__ == "__main__":  # pragma: no cover
    entrypoint()
