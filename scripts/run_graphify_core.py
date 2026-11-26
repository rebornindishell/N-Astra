"""
Graphify Pipeline Runner for 'core/' directory.
Executes Detection, AST extraction, Graph Construction, Community Clustering,
and HTML/Report Exporting strictly adhering to SKILL.md.
"""

import os
import sys
import json
from pathlib import Path

# Paths
ROOT_DIR = Path(os.getcwd())
CORE_DIR = ROOT_DIR / "core"
OUT_DIR = ROOT_DIR / "graphify-out"
OUT_DIR.mkdir(parents=True, exist_ok=True)

# Step 1: Set graphify root and python
(OUT_DIR / ".graphify_python").write_text(sys.executable, encoding="utf-8")
(OUT_DIR / ".graphify_root").write_text(str(CORE_DIR.resolve()), encoding="utf-8")

print(f"=== Step 1: Initialized Graphify Root at: {CORE_DIR} ===")

# Step 2: Detect
from graphify.detect import detect
from graphify.paths import out_path
from graphify.watch import _read_build_excludes, _read_build_gitignore

print("=== Step 2: Detecting files in core/ ===")
detect_result = detect(
    CORE_DIR,
    extra_excludes=_read_build_excludes(out_path()),
    gitignore=_read_build_gitignore(out_path())
)
(OUT_DIR / ".graphify_detect.json").write_text(json.dumps(detect_result, ensure_ascii=False), encoding="utf-8")

print(f"Detected {detect_result['total_files']} files ({detect_result.get('total_words', 0):,} words)")
code_files = [Path(f) for f in detect_result.get("files", {}).get("code", [])]
print(f"  Code files: {len(code_files)}")

# Step 3: AST Extraction
from graphify.extract import extract
print("=== Step 3: Extracting AST for code files ===")
ast_result = extract(code_files, cache_root=CORE_DIR, root=CORE_DIR)
(OUT_DIR / ".graphify_ast.json").write_text(json.dumps(ast_result, indent=2, ensure_ascii=False), encoding="utf-8")
print(f"AST: {len(ast_result['nodes'])} nodes, {len(ast_result['edges'])} edges")

# Semantic Fast-path: code-only directory
(OUT_DIR / ".graphify_semantic.json").write_text(
    json.dumps({'nodes': [], 'edges': [], 'hyperedges': [], 'input_tokens': 0, 'output_tokens': 0}),
    encoding='utf-8'
)

# Step 3 Part C: Merge AST + Semantic
merged = {
    'nodes': ast_result['nodes'],
    'edges': ast_result['edges'],
    'hyperedges': [],
    'input_tokens': 0,
    'output_tokens': 0,
}
(OUT_DIR / ".graphify_extract.json").write_text(json.dumps(merged, indent=2, ensure_ascii=False), encoding="utf-8")
print(f"Merged: {len(merged['nodes'])} nodes, {len(merged['edges'])} edges")

# Step 4: Build graph, cluster, analyze
print("=== Step 4: Building Graph & Communities ===")
from graphify.build import build_from_json
from graphify.cluster import cluster, score_all
from graphify.analyze import god_nodes, surprising_connections, suggest_questions
from graphify.report import generate
from graphify.export import to_json

G = build_from_json(merged, root=str(CORE_DIR), directed=False)
if G.number_of_nodes() == 0:
    print("ERROR: Graph is empty.")
    sys.exit(1)

communities = cluster(G)
cohesion = score_all(G, communities)
gods = god_nodes(G)
surprises = surprising_connections(G, communities)

print(f"Graph built: {G.number_of_nodes()} nodes, {G.number_of_edges()} edges across {len(communities)} communities.")
print(f"Identified {len(gods)} god nodes.")

# Step 5: Label communities intelligently
print("=== Step 5: Labeling Communities ===")
# Assign descriptive names based on member node contents
labels = {}
for cid, members in communities.items():
    member_names = [m.lower() for m in members[:10]]
    combined = " ".join(member_names)
    if any(k in combined for k in ["browser", "page", "playwright", "dom", "click"]):
        labels[cid] = "Browser Perception & Interaction"
    elif any(k in combined for k in ["world_model", "awm", "entity", "state", "frontier"]):
        labels[cid] = "Application World Model & State"
    elif any(k in combined for k in ["auditor", "investigat", "scalpel", "oracle", "test_plan"]):
        labels[cid] = "Security Reasoning & Hypothesis Oracles"
    elif any(k in combined for k in ["api", "spec", "openapi", "swagger", "wsdl", "soap"]):
        labels[cid] = "API & Protocol Ingestion"
    elif any(k in combined for k in ["intercept", "wire", "traffic", "har"]):
        labels[cid] = "Network & Wire Interception"
    elif any(k in combined for k in ["auth", "token", "session", "credential"]):
        labels[cid] = "Authentication & Session Continuity"
    elif any(k in combined for k in ["rag", "payload", "triage"]):
        labels[cid] = "Triage & Offensive Knowledge RAG"
    else:
        # Default fallback to top node title
        top_node = members[0].split(":")[-1] if members else f"Module {cid}"
        labels[cid] = f"Subsystem: {top_node[:25]}"

questions = suggest_questions(G, communities, labels)
report = generate(G, communities, cohesion, labels, gods, surprises, detect_result, {'input': 0, 'output': 0}, str(CORE_DIR), suggested_questions=questions)
(OUT_DIR / "GRAPH_REPORT.md").write_text(report, encoding="utf-8")
(OUT_DIR / ".graphify_labels.json").write_text(json.dumps({str(k): v for k, v in labels.items()}, ensure_ascii=False), encoding="utf-8")

to_json(G, communities, str(OUT_DIR / "graph.json"), force=True, community_labels=labels)
print("Saved GRAPH_REPORT.md and graph.json.")

# Step 6: Export HTML
print("=== Step 6: Exporting Interactive HTML Visualizer ===")
try:
    from graphify.export import to_html
    to_html(G, communities, str(OUT_DIR / "graph.html"), community_labels=labels)
    print(f"HTML Visualizer exported to: {OUT_DIR / 'graph.html'}")
except Exception as html_err:
    print(f"Notice during direct to_html: {html_err}, attempting CLI export...")
    import subprocess
    subprocess.run([sys.executable, "-m", "graphify", "export", "html"], cwd=str(ROOT_DIR))

print("=== Graphify Pipeline Completed Successfully! ===")
