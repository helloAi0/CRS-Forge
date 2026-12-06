"""AST-backed Python security scanner and multi-language static sink analyzer."""

from __future__ import annotations

import ast
from pathlib import Path

from crs_forge.agents.reasoning import DeterministicReasoningBackend
from crs_forge.models.agent_messages import SeverityLevel, VulnerabilityFinding


class _PythonSecurityAstVisitor(ast.NodeVisitor):
    """Walks a Python AST to identify high-confidence vulnerability sinks."""

    def __init__(self, file_path: str, source_lines: list[str], correlation_id: str) -> None:
        self.file_path = file_path
        self.source_lines = source_lines
        self.correlation_id = correlation_id
        self.findings: list[VulnerabilityFinding] = []

    def _snippet_at(self, lineno: int) -> str:
        if 1 <= lineno <= len(self.source_lines):
            return self.source_lines[lineno - 1].strip()[:512]
        return ""

    def _add_finding(
        self,
        *,
        lineno: int,
        end_lineno: int,
        cwe_id: str,
        severity: SeverityLevel,
        summary: str,
        confidence: float = 0.95,
    ) -> None:
        idx = len(self.findings) + 1
        self.findings.append(
            VulnerabilityFinding(
                finding_id=f"{self.correlation_id}-AST-{idx:03d}",
                cwe_id=cwe_id,
                severity=severity,
                file_path=self.file_path,
                line_start=max(1, lineno),
                line_end=max(1, end_lineno),
                summary=summary,
                evidence_snippet=self._snippet_at(lineno),
                confidence=confidence,
            )
        )

    @staticmethod
    def _resolve_call_name(node: ast.expr) -> str:
        if isinstance(node, ast.Name):
            return node.id
        if isinstance(node, ast.Attribute):
            prefix = _PythonSecurityAstVisitor._resolve_call_name(node.value)
            return f"{prefix}.{node.attr}" if prefix else node.attr
        return ""

    @staticmethod
    def _has_keyword_true(call: ast.Call, kw_name: str) -> bool:
        for kw in call.keywords:
            if kw.arg == kw_name and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                return True
        return False

    @staticmethod
    def _has_keyword_false(call: ast.Call, kw_name: str) -> bool:
        for kw in call.keywords:
            if kw.arg == kw_name and isinstance(kw.value, ast.Constant) and kw.value.value is False:
                return True
        return False

    def visit_Call(self, node: ast.Call) -> None:
        call_name = self._resolve_call_name(node.func)
        end_line = getattr(node, "end_lineno", None) or node.lineno

        if call_name in ("eval", "exec"):
            self._add_finding(
                lineno=node.lineno,
                end_lineno=end_line,
                cwe_id="CWE-95",
                severity=SeverityLevel.HIGH,
                summary=f"AST detected dynamic {call_name}() call; use ast.literal_eval() or explicit dispatch.",
            )
        elif call_name in (
            "subprocess.run",
            "subprocess.Popen",
            "subprocess.call",
            "subprocess.check_call",
            "subprocess.check_output",
        ) and self._has_keyword_true(node, "shell"):
            self._add_finding(
                lineno=node.lineno,
                end_lineno=end_line,
                cwe_id="CWE-78",
                severity=SeverityLevel.HIGH,
                summary=f"AST detected {call_name}() with shell=True; pass argument list with shell=False.",
            )
        elif call_name in ("os.system", "os.popen"):
            self._add_finding(
                lineno=node.lineno,
                end_lineno=end_line,
                cwe_id="CWE-78",
                severity=SeverityLevel.HIGH,
                summary=f"AST detected {call_name}() shell execution sink; replace with subprocess.run(..., shell=False).",
            )
        elif call_name in ("pickle.loads", "pickle.load", "cPickle.loads", "cPickle.load"):
            self._add_finding(
                lineno=node.lineno,
                end_lineno=end_line,
                cwe_id="CWE-502",
                severity=SeverityLevel.CRITICAL,
                summary=f"AST detected unsafe {call_name}() deserialization; use JSON or signed schemas.",
            )
        elif call_name == "yaml.load":
            has_safe_loader = any(
                kw.arg == "Loader" and "SafeLoader" in self._resolve_call_name(kw.value)
                for kw in node.keywords
            )
            if not has_safe_loader:
                self._add_finding(
                    lineno=node.lineno,
                    end_lineno=end_line,
                    cwe_id="CWE-502",
                    severity=SeverityLevel.HIGH,
                    summary="AST detected yaml.load() without SafeLoader; replace with yaml.safe_load().",
                )
        elif call_name in ("hashlib.md5", "hashlib.sha1") and not self._has_keyword_false(
            node, "usedforsecurity"
        ):
            self._add_finding(
                lineno=node.lineno,
                end_lineno=end_line,
                cwe_id="CWE-327",
                severity=SeverityLevel.MEDIUM,
                summary=f"AST detected weak hash algorithm {call_name}(); use hashlib.sha256().",
                confidence=0.90,
            )

        self.generic_visit(node)


class PythonAstSecurityScanner:
    """Parses Python source into an AST and scans executable call nodes."""

    def scan_source(
        self,
        *,
        file_path: str,
        source_text: str,
        correlation_id: str,
    ) -> list[VulnerabilityFinding]:
        tree = ast.parse(source_text, filename=file_path)
        visitor = _PythonSecurityAstVisitor(
            file_path=file_path,
            source_lines=source_text.splitlines(),
            correlation_id=correlation_id,
        )
        visitor.visit(tree)
        return visitor.findings


class MultiLanguageStaticScanner:
    """Dispatches Python files to AST analysis and C/C++ files to comment-aware sink scanning."""

    def __init__(self) -> None:
        self._py_scanner = PythonAstSecurityScanner()
        self._fallback_backend = DeterministicReasoningBackend()

    def scan_file(
        self,
        *,
        target_path: str | Path,
        correlation_id: str,
    ) -> list[VulnerabilityFinding]:
        path = Path(target_path)
        if not path.is_file():
            raise FileNotFoundError(f"Scan target does not exist: {path}")

        source_text = path.read_text(encoding="utf-8", errors="replace")
        normalized_path = path.as_posix()

        if path.suffix.lower() == ".py":
            return self._py_scanner.scan_source(
                file_path=normalized_path,
                source_text=source_text,
                correlation_id=correlation_id,
            )

        numbered_lines = "\n".join(
            f"{idx}: {line}" for idx, line in enumerate(source_text.splitlines(), start=1)
        )
        return self._fallback_backend.analyze_snippet(
            file_path=normalized_path,
            numbered_snippet=numbered_lines,
            correlation_id=correlation_id,
        )
