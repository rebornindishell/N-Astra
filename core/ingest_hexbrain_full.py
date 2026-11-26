"""
Full HexBrain Threat Intel & Bypass Library Ingestion Script.
Harvests all 64 payload topics and 18 protection bypass categories from HexBrain AI,
distills them into target-agnostic empirical schemas, and embeds them into
HybridGraphRAG and Embedded Qdrant via FastEmbed.
"""

import sys
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

import logging
from core.hexbrain_harvester import HexBrainHarvester

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")

def main():
    print("[*] Starting Full HexBrain Threat Intelligence Ingestion...")
    harvester = HexBrainHarvester()
    
    print("[*] Harvesting all 64 payload topics and 18 bypass categories from HexBrain...")
    items = harvester.harvest_all()
    print(f"[+] Harvested {len(items)} structured threat intelligence items.")
    
    print("[*] Vectorizing and ingesting into HybridGraphRAG & Qdrant via FastEmbed...")
    ingested_count = harvester.ingest_into_rag(items)
    print(f"[+] Successfully ingested {ingested_count} chunks into local RAG knowledge base!")

if __name__ == "__main__":
    main()
