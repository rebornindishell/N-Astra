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
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
if sys.stderr and hasattr(sys.stderr, "reconfigure"):
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")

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


async def run_single_query(query: str, use_llm: bool = False):
    print(f"\n[*] Searching Knowledge Bases for: \"{query}\"...\n")
    if use_llm:
        response = await pentest_advisor.advise_with_llm(query)
    else:
        rag_data = pentest_advisor.query_knowledge_bases(query)
        response = pentest_advisor.format_advisor_response(rag_data)
    print(response)
    print("\n" + "=" * 80 + "\n")


async def run_interactive_shell(use_llm: bool = False):
    print_banner()
    print("Type your question or scenario below (e.g. 'Found LFI parameter on Apache PHP, how do I escalate?').")
    print("Type 'exit', 'quit', or press Ctrl+C to stop.\n")

    mode_label = "LLM + RAG" if use_llm else "Direct RAG (Instant <50ms)"
    print(f"[*] Active Mode: {mode_label}\n")

    while True:
        try:
            query = input("[Pentest Copilot]> ").strip()
            if not query:
                continue
            if query.lower() in ("exit", "quit", "q"):
                print("\n[+] Exiting Pentest Copilot. Good hunting!")
                break

            await run_single_query(query, use_llm=use_llm)
        except (KeyboardInterrupt, EOFError):
            print("\n\n[+] Exiting Pentest Copilot. Good hunting!")
            break


def main():
    parser = argparse.ArgumentParser(
        description="N-Astra Interactive Pentest Copilot & RAG Knowledge Base Advisor"
    )
    parser.add_argument(
        "query",
        nargs="?",
        help="Optional single query string to advise on. If omitted, launches interactive shell.",
    )
    parser.add_argument(
        "--llm",
        action="store_true",
        help="Pass RAG context through local Ollama LLM for conversational synthesis.",
    )

    args = parser.parse_args()

    if args.query:
        asyncio.run(run_single_query(args.query, use_llm=args.llm))
    else:
        asyncio.run(run_interactive_shell(use_llm=args.llm))


if __name__ == "__main__":
    main()
