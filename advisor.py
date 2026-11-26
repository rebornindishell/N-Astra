#!/usr/bin/env python3
"""
N-Astra Pentest Copilot & RAG Knowledge Base Advisor CLI
Interactive CLI allowing human pentesters to query all vector knowledge bases
(CAPEC, Nuclei, SecLists Payloads, API Schemas) anytime they are stuck.
"""

import argparse
import asyncio
import sys
from pathlib import Path

if sys.stdout and hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace", line_buffering=True)
if sys.stderr and hasattr(sys.stderr, "reconfigure"):
    sys.stderr.reconfigure(encoding="utf-8", errors="replace", line_buffering=True)

# Ensure project root is in PYTHONPATH
sys.path.insert(0, str(Path(__file__).resolve().parent))

from core.advisor import pentest_advisor


def print_banner():
    banner = """
================================================================================
     N-Astra Pentest Copilot & RAG Knowledge Base Advisor
     Dense Multi-Vector Semantic Retrieval & Attack Path Recommendations
================================================================================
  [+] Knowledge Bases Active:
      - 13,722 Nuclei & DAST Templates (data/nuclei_vectors.npy)
      -    615 MITRE CAPEC Attack Patterns & CWEs (data/capec_vectors.npy)
      -  3,498 SecLists Fuzzing & Evasion Payloads (data/payload_vectors.npy)
      - 17,460 HackTricks & Cloud Pentesting Sections (data/hacktricks_vectors.npy)
      -     95 Target API Specification Endpoints (data/api_vectors.npy)
--------------------------------------------------------------------------------
"""
    print(banner)


async def run_single_query(query: str, use_llm: bool = False, explain: bool = False, output_json: bool = False):
    if output_json:
        plan = pentest_advisor.advise_plan(query, explain=explain)
        print(plan.to_json(indent=2))
        return

    print(f"\n[*] Searching Knowledge Bases for: \"{query}\"...\n")
    if use_llm:
        response = await pentest_advisor.advise_with_llm(query)
    else:
        response = pentest_advisor.advise(query, explain=explain)
    print(response)
    print("\n" + "=" * 80 + "\n")


async def run_interactive_shell(use_llm: bool = False, explain: bool = False):
    print_banner()
    print("Type your question or scenario below (e.g. 'Found LFI parameter on Apache PHP, how do I escalate?').")
    print("Type 'exit', 'quit', or press Ctrl+C to stop.\n")

    mode_label = "LLM + Multi-Vector RAG Synthesis" if use_llm else "Target-Aware Pentest Knowledge Engine (Instant <200ms)"
    print(f"[*] Active Mode: {mode_label}\n")

    while True:
        try:
            query = input("[Pentest Copilot]> ").strip()
            if not query:
                continue
            if query.lower() in ("exit", "quit", "q"):
                print("\n[+] Exiting Pentest Copilot. Good hunting!")
                break

            await run_single_query(query, use_llm=use_llm, explain=explain)
        except (KeyboardInterrupt, EOFError):
            print("\n\n[+] Exiting Pentest Copilot. Good hunting!")
            break


def main():
    parser = argparse.ArgumentParser(
        description="N-Astra Interactive Pentest Copilot & Target-Aware Pentest Knowledge Engine"
    )
    parser.add_argument(
        "query",
        nargs="?",
        help="Optional single query string to advise on. If omitted, launches interactive shell.",
    )
    parser.add_argument(
        "--explain",
        "--debug",
        action="store_true",
        help="Display detailed scoring breakdown, target classification, and filtered noise.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Output structured JSON ContextEnvelope for Burp MCP agent consumption.",
    )
    parser.add_argument(
        "--llm",
        action="store_true",
        help="Enable local LLM synthesis over retrieved knowledge base test cases.",
    )
    parser.add_argument(
        "--no-llm",
        action="store_true",
        help="Force direct high-speed deterministic output (default).",
    )

    args = parser.parse_args()
    use_llm = args.llm and not args.no_llm

    if args.query:
        asyncio.run(run_single_query(args.query, use_llm=use_llm, explain=args.explain, output_json=args.json))
    else:
        asyncio.run(run_interactive_shell(use_llm=use_llm, explain=args.explain))


if __name__ == "__main__":
    main()
