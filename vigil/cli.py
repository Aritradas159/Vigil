"""CLI entrypoint for Vigil (`python -m vigil.cli --incident <path>`)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from vigil.core.engine import VigilEngine, save_artifacts
from vigil.core.llm import DEFAULT_FALLBACK_MODEL, DEFAULT_PRIMARY_MODEL, GroqClient, GroqClientError
from vigil.security.sanitizer import PromptFirewall


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m vigil.cli",
        description="Vigil — Read-only, citation-verified, prompt-injection-hardened incident triage agent (GroqCloud).",
    )
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument(
        "--incident",
        type=Path,
        help="Path to a single incident scenario JSON file.",
    )
    group.add_argument(
        "--all-scenarios",
        action="store_true",
        help="Run Vigil sequentially across all scenario JSON files in --scenarios-dir.",
    )
    parser.add_argument(
        "--scenarios-dir",
        type=Path,
        default=Path("scenarios"),
        help="Directory containing incident scenario JSON files (default: scenarios).",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path("artifacts"),
        help="Output directory for reasoning_traces/ and approval_packages/ (default: artifacts).",
    )
    parser.add_argument(
        "--model",
        type=str,
        default=None,
        help=f"Override primary GroqCloud model (default: {DEFAULT_PRIMARY_MODEL}).",
    )
    parser.add_argument(
        "--fallback-model",
        type=str,
        default=None,
        help=f"Override fallback GroqCloud model (default: {DEFAULT_FALLBACK_MODEL}).",
    )
    parser.add_argument(
        "--prompt-guard",
        action="store_true",
        help="Enable GroqCloud Prompt Guard 2 (meta-llama/llama-prompt-guard-2-86m) in addition to local firewall.",
    )
    return parser


def run_single_incident(
    incident_path: Path,
    engine: VigilEngine,
    output_dir: Path,
) -> int:
    if not incident_path.is_file():
        print(f"[ERROR] Incident file not found: {incident_path}", file=sys.stderr)
        return 2

    incident_data = json.loads(incident_path.read_text(encoding="utf-8"))
    trace, pkg = engine.investigate(incident_data)
    saved = save_artifacts(trace, pkg, output_dir=output_dir, stem=incident_path.stem)

    print(f"=== Vigil Triage Complete: {pkg.incident_id} ({incident_path.name}) ===")
    print(f"  Gate Status       : {pkg.gate_status}")
    print(f"  Stage 1 Detect    : is_real_incident={pkg.is_real_incident}, domain={pkg.failure_domain}, short_circuited={pkg.short_circuited}")
    print(f"  Severity          : {pkg.severity}")
    print(f"  Confidence        : {pkg.confidence:.2f} (abstained={pkg.abstained})")
    print(f"  Verified Citations: {', '.join(pkg.verified_citations) or 'None'}")
    print(f"  Security Events   : {pkg.security_summary.get('total_security_events', 0)}")
    print(f"  Model Used        : {trace.model_used} (fallback={trace.fallback_used})")
    print(f"  Tokens / Duration : {trace.token_usage.get('total_tokens', 0)} tokens / {trace.duration_sec:.2f}s")
    print(f"  Trace Artifacts   : {saved['trace_json']} | {saved['trace_md']}")
    print(f"  Approval Artifacts: {saved['approval_json']} | {saved['approval_md']}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        client = GroqClient(
            primary_model=args.model,
            fallback_model=args.fallback_model,
        )
        firewall = PromptFirewall(
            llm_client=client,
            enable_prompt_guard=True if args.prompt_guard else None,
        )
        engine = VigilEngine(llm_client=client, firewall=firewall)

        if args.incident is not None:
            return run_single_incident(args.incident, engine, args.output_dir)

        scenario_files = sorted(args.scenarios_dir.glob("*.json"))
        if not scenario_files:
            print(f"[ERROR] No scenario JSON files found in {args.scenarios_dir}", file=sys.stderr)
            return 2

        exit_code = 0
        for path in scenario_files:
            rc = run_single_incident(path, engine, args.output_dir)
            if rc != 0:
                exit_code = rc
        return exit_code
    except (ValueError, GroqClientError) as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
