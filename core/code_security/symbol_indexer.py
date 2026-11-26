"""
Workspace Symbol Indexer & Multi-Hop Call Chain Traversal.
Inspired by Protect AI VulnHuntr and DataDog SAIST.

Indexes classes, functions, methods, and route definitions across a repository,
allowing the AI triage engine to resolve imported/called symbols on demand
and follow taint flow across file boundaries.
"""
import ast
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Set, Any


@dataclass
class SymbolDefinition:
    name: str
    symbol_type: str  # "function", "class", "method", "route"
    file_path: str
    start_line: int
    end_line: int
    signature: str = ""
    parameters: List[str] = field(default_factory=list)
    body_snippet: str = ""
    decorators: List[str] = field(default_factory=list)
    calls_symbols: List[str] = field(default_factory=list)


class WorkspaceSymbolIndexer:
    """
    Builds and queries an in-memory index of symbol definitions across a codebase.
    """

    def __init__(self, target_dir: Path):
        self.target_dir = Path(target_dir).resolve()
        # Mapping: symbol_name -> List[SymbolDefinition] (handles duplicate names in different files)
        self.index: Dict[str, List[SymbolDefinition]] = {}
        # Route index: file_path -> List[SymbolDefinition] (for peer endpoint context)
        self.route_index: Dict[str, List[SymbolDefinition]] = {}

    def index_workspace(self, max_file_size: int = 500_000) -> int:
        """
        Indexes all Python, JS/TS, PHP, and Go files in target_dir.
        Returns the total number of indexed symbols.
        """
        total_symbols = 0
        supported_exts = {".py", ".js", ".jsx", ".ts", ".tsx", ".php", ".go"}

        for path in self.target_dir.rglob("*"):
            if not path.is_file() or path.suffix.lower() not in supported_exts:
                continue
            if path.stat().st_size > max_file_size:
                continue

            parts = [p.lower() for p in path.parts]
            if any(ign in parts for ign in {"node_modules", ".git", "venv", ".venv", "dist", "build"}):
                continue

            try:
                rel_path = str(path.relative_to(self.target_dir))
                content = path.read_text(encoding="utf-8", errors="ignore")
                symbols = self._index_file(rel_path, content, path.suffix.lower())
                total_symbols += len(symbols)

                for sym in symbols:
                    if sym.name not in self.index:
                        self.index[sym.name] = []
                    self.index[sym.name].append(sym)

                    # Also store qualified name if method
                    if sym.symbol_type == "route":
                        if sym.file_path not in self.route_index:
                            self.route_index[sym.file_path] = []
                        self.route_index[sym.file_path].append(sym)

            except Exception:
                continue

        return total_symbols

    def _index_file(self, rel_path: str, content: str, ext: str) -> List[SymbolDefinition]:
        if ext == ".py":
            return self._index_python(rel_path, content)
        else:
            return self._index_regex(rel_path, content, ext)

    def _index_python(self, rel_path: str, content: str) -> List[SymbolDefinition]:
        symbols: List[SymbolDefinition] = []
        try:
            tree = ast.parse(content, filename=rel_path)
            lines = content.splitlines()

            for node in ast.walk(tree):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    start = node.lineno
                    end = getattr(node, "end_lineno", start + len(node.body))
                    snip = "\n".join(lines[start - 1:end])
                    params = [arg.arg for arg in node.args.args]
                    decs = []
                    is_route = False

                    for d in node.decorator_list:
                        dec_str = ast.unparse(d) if hasattr(ast, "unparse") else ""
                        decs.append(dec_str)
                        if any(r_kw in dec_str.lower() for r_kw in ["route", "get", "post", "put", "delete"]):
                            is_route = True

                    # Find called functions inside this function
                    called = []
                    for child in ast.walk(node):
                        if isinstance(child, ast.Call) and isinstance(child.func, ast.Name):
                            called.append(child.func.id)
                        elif isinstance(child, ast.Call) and isinstance(child.func, ast.Attribute):
                            called.append(child.func.attr)

                    sym_type = "route" if is_route else "function"
                    symbols.append(SymbolDefinition(
                        name=node.name,
                        symbol_type=sym_type,
                        file_path=rel_path,
                        start_line=start,
                        end_line=end,
                        signature=f"def {node.name}({', '.join(params)})",
                        parameters=params,
                        body_snippet=snip,
                        decorators=decs,
                        calls_symbols=called,
                    ))

                elif isinstance(node, ast.ClassDef):
                    start = node.lineno
                    end = getattr(node, "end_lineno", start + 20)
                    snip = "\n".join(lines[start - 1:end])
                    symbols.append(SymbolDefinition(
                        name=node.name,
                        symbol_type="class",
                        file_path=rel_path,
                        start_line=start,
                        end_line=end,
                        signature=f"class {node.name}",
                        body_snippet=snip,
                    ))

        except Exception:
            pass

        return symbols

    def _index_regex(self, rel_path: str, content: str, ext: str) -> List[SymbolDefinition]:
        symbols: List[SymbolDefinition] = []
        lines = content.splitlines()

        # Generic function regex: function foo( or def foo( or func foo(
        func_pat = re.compile(r'(?:function\s+|def\s+|func\s+)(\w+)\s*\(([^)]*)\)')
        class_pat = re.compile(r'(?:class|type|struct)\s+(\w+)')

        for idx, line in enumerate(lines, start=1):
            f_match = func_pat.search(line)
            if f_match:
                name = f_match.group(1)
                args = [a.strip() for a in f_match.group(2).split(",") if a.strip()]
                snip = "\n".join(lines[idx - 1:min(len(lines), idx + 25)])
                symbols.append(SymbolDefinition(
                    name=name,
                    symbol_type="function",
                    file_path=rel_path,
                    start_line=idx,
                    end_line=min(len(lines), idx + 25),
                    signature=f"{name}({', '.join(args)})",
                    parameters=args,
                    body_snippet=snip,
                ))

            c_match = class_pat.search(line)
            if c_match:
                name = c_match.group(1)
                snip = "\n".join(lines[idx - 1:min(len(lines), idx + 15)])
                symbols.append(SymbolDefinition(
                    name=name,
                    symbol_type="class",
                    file_path=rel_path,
                    start_line=idx,
                    end_line=min(len(lines), idx + 15),
                    signature=f"class {name}",
                    body_snippet=snip,
                ))

        return symbols

    def resolve_symbol(self, symbol_name: str, calling_file: Optional[str] = None) -> Optional[SymbolDefinition]:
        """
        Resolves a symbol name across the codebase.
        Prioritizes definitions in the calling file's directory if multiple exist.
        """
        candidates = self.index.get(symbol_name)
        if not candidates:
            # Try matching tail of attribute expression (e.g. "service.process" -> "process")
            if "." in symbol_name:
                short_name = symbol_name.split(".")[-1]
                candidates = self.index.get(short_name)

        if not candidates:
            return None

        if len(candidates) == 1 or not calling_file:
            return candidates[0]

        # Prefer candidates in the same directory
        calling_dir = Path(calling_file).parent
        for c in candidates:
            if Path(c.file_path).parent == calling_dir:
                return c

        return candidates[0]

    def get_peer_routes(self, file_path: str, max_count: int = 3) -> List[SymbolDefinition]:
        """
        Returns sibling routes in the same file or directory for peer inconsistency checking.
        """
        routes = self.route_index.get(file_path, [])
        if not routes:
            parent_dir = Path(file_path).parent
            for path_key, r_list in self.route_index.items():
                if Path(path_key).parent == parent_dir and path_key != file_path:
                    routes.extend(r_list)

        return routes[:max_count]
