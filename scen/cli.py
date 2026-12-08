"""SCEN command line.

  scen scan [PATH ...] [--tls HOST[:PORT] ...] [--out DIR] [--format all|html|cbom|json] [--fail-on LEVEL]
  scen tls HOST[:PORT] [...]
  scen demo
  scen version
"""

import argparse
import json
import os
import sys

from . import __version__
from .algorithms import SEVERITY_ORDER
from .cbom import build_cbom
from .report import render_html, terminal_summary, summarize, readiness_score
from .scanner import scan_path


def _run(paths, tls_targets, out_dir, fmt, fail_on, include_vendor, quiet):
    findings, files_scanned = [], 0
    paths = paths or []
    if len(paths) == 1:
        project = os.path.basename(os.path.abspath(paths[0])) or paths[0]
    elif paths:
        project = ", ".join(os.path.basename(os.path.abspath(p)) or p for p in paths)
    else:
        project = tls_targets[0] if tls_targets else "scan"
    for path in paths:
        if not os.path.exists(path):
            print(f"scen: path not found: {path}", file=sys.stderr)
            return 2
        found, count = scan_path(path, include_vendor=include_vendor)
        if len(paths) > 1:
            prefix = os.path.abspath(path).rstrip("/") + "/"
            for f in found:
                f.location = prefix + f.location if f.source != "tls" else f.location
        findings.extend(found)
        files_scanned += count

    checked = []
    if tls_targets:
        from .tls import scan_tls
        for target in tls_targets:
            try:
                tls_findings, summary = scan_tls(target)
                findings.extend(tls_findings)
                checked.append(target)
                if not quiet:
                    print(f"scen: {target}: {summary['protocol']} {summary['cipher']}", file=sys.stderr)
            except (OSError, ValueError) as exc:
                print(f"scen: could not connect to {target}: {exc}", file=sys.stderr)

    findings.sort(key=lambda f: (SEVERITY_ORDER[f.severity], f.location, f.line))
    os.makedirs(out_dir, exist_ok=True)
    outputs = []
    if fmt in ("all", "html"):
        p = os.path.join(out_dir, "scen-report.html")
        with open(p, "w", encoding="utf-8") as fh:
            fh.write(render_html(findings, project, files_scanned, checked))
        outputs.append(p)
    if fmt in ("all", "cbom"):
        p = os.path.join(out_dir, "scen-cbom.json")
        with open(p, "w", encoding="utf-8") as fh:
            json.dump(build_cbom(findings, project, readiness_score(findings)), fh, indent=2)
        outputs.append(p)
    if fmt in ("all", "json"):
        p = os.path.join(out_dir, "scen-findings.json")
        with open(p, "w", encoding="utf-8") as fh:
            json.dump({"tool": "scen", "version": __version__, "project": project,
                       "files_scanned": files_scanned, "summary": summarize(findings),
                       "findings": [f.to_dict() for f in findings]}, fh, indent=2)
        outputs.append(p)

    if not quiet:
        print(terminal_summary(findings, files_scanned, outputs, use_color=sys.stdout.isatty()))

    if fail_on:
        limit = SEVERITY_ORDER[fail_on]
        if any(SEVERITY_ORDER[f.severity] <= limit for f in findings if f.severity != "info"):
            return 1
    return 0


def main(argv=None):
    if os.name == "nt":
        os.system("")  # turns on colour codes in older Windows terminals
    parser = argparse.ArgumentParser(prog="scen", description="Find the cryptography that quantum computers will break.")
    sub = parser.add_subparsers(dest="command")

    p_scan = sub.add_parser("scan", help="scan a project folder (and optionally live servers)")
    p_scan.add_argument("paths", nargs="*", default=["."], metavar="PATH",
                        help="folders or files to scan (default: current folder)")
    p_scan.add_argument("--tls", action="append", default=[], metavar="HOST[:PORT]", help="also check a live server")
    p_scan.add_argument("--out", default=".", help="folder for the reports (default: current folder)")
    p_scan.add_argument("--format", default="all", choices=["all", "html", "cbom", "json"])
    p_scan.add_argument("--fail-on", choices=["critical", "high", "medium", "low"],
                        help="exit with code 1 if findings at this severity or worse exist (for CI)")
    p_scan.add_argument("--include-vendor", action="store_true", help="also scan vendor/ folders")
    p_scan.add_argument("-q", "--quiet", action="store_true")

    p_tls = sub.add_parser("tls", help="check only live servers")
    p_tls.add_argument("targets", nargs="+", metavar="HOST[:PORT]")
    p_tls.add_argument("--out", default=".")
    p_tls.add_argument("--format", default="all", choices=["all", "html", "cbom", "json"])
    p_tls.add_argument("--fail-on", choices=["critical", "high", "medium", "low"])
    p_tls.add_argument("-q", "--quiet", action="store_true")

    p_demo = sub.add_parser("demo", help="scan a fake sample project to see how SCEN works (reads none of your files)")
    p_demo.add_argument("--out", default="scen-demo", help="folder for the demo reports (default: ./scen-demo)")
    p_demo.add_argument("--no-open", action="store_true", help="do not open the report in the browser")

    sub.add_parser("version", help="print the version")

    args = parser.parse_args(argv)
    if args.command == "version":
        print(f"scen {__version__}")
        return 0
    if args.command == "demo":
        from .demo import run_demo
        run_demo(args.out, open_browser=not args.no_open)
        return 0
    if args.command == "scan":
        return _run(args.paths, args.tls, args.out, args.format, args.fail_on, args.include_vendor, args.quiet)
    if args.command == "tls":
        return _run(None, args.targets, args.out, args.format, args.fail_on, False, args.quiet)
    parser.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
