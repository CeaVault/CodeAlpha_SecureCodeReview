# code_reviewer.py — custom vulnerability scanner
import ast, re, subprocess, sys
from pathlib import Path
from datetime import datetime

SEVERITY = {"HIGH": "[HIGH]", "MEDIUM": "[MEDIUM]", "LOW": "[LOW]"}
findings = []

PATTERNS = [
    (r'(password|passwd|secret|api_key)\s*=\s*["\'][^"\']{4,}',
     "HIGH", "Hardcoded credential",
     "Store secrets in environment variables using os.getenv()"),

    (r'shell\s*=\s*True',
     "HIGH", "Command Injection risk (shell=True)",
     "Use subprocess.run([cmd, arg], shell=False) with argument list"),

    (r'pickle\.(load|loads)\s*\(',
     "HIGH", "Insecure deserialisation (pickle)",
     "Use json instead of pickle for untrusted data"),

    (r'hashlib\.(md5|sha1)\s*\(',
     "MEDIUM", "Weak hash algorithm",
     "Use hashlib.sha256 or bcrypt for passwords"),

    (r'exec\s*\(|eval\s*\(',
     "HIGH", "Arbitrary code execution (exec/eval)",
     "Remove eval/exec and use safe alternatives"),

    (r'open\s*\(\s*["\'][^"\']*["\'\s]*\+\s*\w',
     "MEDIUM", "Potential path traversal",
     "Validate file paths using Path.resolve()"),
]

def pattern_scan(source, filepath):
    for lineno, line in enumerate(source.splitlines(), 1):
        for pattern, sev, title, fix in PATTERNS:
            if re.search(pattern, line, re.IGNORECASE):
                findings.append({
                    "file": filepath, "line": lineno,
                    "severity": sev, "title": title,
                    "code": line.strip(), "fix": fix
                })

class SQLInjectionVisitor(ast.NodeVisitor):
    def __init__(self, filepath):
        self.filepath = filepath

    def visit_Call(self, node):
        if isinstance(node.func, ast.Attribute) and \
           node.func.attr in ("execute", "executemany"):
            if node.args:
                first_arg = node.args[0]
                if isinstance(first_arg, (ast.JoinedStr, ast.BinOp)):
                    findings.append({
                        "file": self.filepath,
                        "line": node.lineno,
                        "severity": "HIGH",
                        "title": "SQL Injection — dynamic query",
                        "code": f"execute() at line {node.lineno}",
                        "fix": "Use parameterised queries: execute('SELECT * WHERE id=?', (val,))"
                    })
        self.generic_visit(node)

def ast_scan(source, filepath):
    try:
        tree = ast.parse(source)
        SQLInjectionVisitor(filepath).visit(tree)
    except SyntaxError as e:
        print(f"  Syntax error in {filepath}: {e}")

def generate_report(target):
    report_file = f"security_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"
    high = [f for f in findings if f["severity"] == "HIGH"]
    med  = [f for f in findings if f["severity"] == "MEDIUM"]
    low  = [f for f in findings if f["severity"] == "LOW"]

    lines = [
        "=" * 60,
        "  SECURE CODE REVIEW REPORT — CodeAlpha",
        f"  Target  : {target}",
        f"  Date    : {datetime.now().strftime('%Y-%m-%d %H:%M')}",
        f"  Findings: {len(findings)} total — {len(high)} HIGH, {len(med)} MEDIUM, {len(low)} LOW",
        "=" * 60, "",
    ]

    for severity in ("HIGH", "MEDIUM", "LOW"):
        group = [f for f in findings if f["severity"] == severity]
        if not group:
            continue
        lines.append(f"\n{SEVERITY[severity]} {severity} SEVERITY ({len(group)} issues)")
        lines.append("-" * 40)
        for i, f in enumerate(group, 1):
            lines += [
                f"\n  [{i}] {f['title']}",
                f"      File : {f['file']} (line {f['line']})",
                f"      Code : {f['code']}",
                f"      Fix  : {f['fix']}",
            ]

    lines += [
        "\n" + "=" * 60,
        "REMEDIATION PRIORITY: Fix all HIGH first, then MEDIUM.",
        "=" * 60
    ]

    report = "\n".join(lines)
    print(report)
    Path(report_file).write_text(report, encoding="utf-8")
    print(f"\nReport saved → {report_file}")

def review(target_path):
    path = Path(target_path)
    files = list(path.rglob("*.py")) if path.is_dir() else [path]
    for file in files:
        source = file.read_text(errors="ignore")
        pattern_scan(source, str(file))
        ast_scan(source, str(file))
    generate_report(target_path)

if __name__ == "__main__":
    target = sys.argv[1] if len(sys.argv) > 1 else "vulnerable_sample.py"
    review(target)