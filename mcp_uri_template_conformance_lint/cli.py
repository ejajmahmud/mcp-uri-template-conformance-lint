"""CLI entrypoint for mcp-uri-template-conformance-lint."""
import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from .core import UriTemplateError, lint_resource_template


def _demo_templates() -> List[Dict[str, Any]]:
    return [
        {
            "case": "valid_level2_repo_template",
            "template": {"uriTemplate": "repo://{owner}/{repo}/blob/{+path}", "mimeType": "text/plain"},
            "sample": {"owner": "acme", "repo": "sdk", "path": "docs/guide.md"},
        },
        {
            "case": "traversal_attack_sample",
            "template": {"uriTemplate": "file:///workspace/{path}", "mimeType": "application/json"},
            "sample": {"path": "%2e%2e/%2e%2e/etc/passwd"},
        },
    ]


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="mcp-uri-template-conformance-lint",
        description="Lint MCP RFC-6570 URI templates, test safe expansion, and check MIME declarations.",
    )
    parser.add_argument("--demo", action="store_true", help="Run built-in MCP URI template lint scenarios")
    parser.add_argument("--input", type=str, help="Path to JSON file with resource template and optional sample")
    args = parser.parse_args(argv)

    if args.demo:
        results = []
        for item in _demo_templates():
            rep = lint_resource_template(item["template"], sample_values=item["sample"])
            results.append({"case": item["case"], "report": rep.to_dict()})
        print(json.dumps({"demo": True, "results": results}, indent=2))
        return 0

    if not args.input:
        parser.error("Provide --input <template.json> or --demo")

    try:
        raw = json.loads(Path(args.input).read_text(encoding="utf-8"))
        if isinstance(raw, dict) and "template" in raw:
            tpl = raw["template"]
            sample = raw.get("sample")
        else:
            tpl = raw
            sample = None
        rep = lint_resource_template(tpl, sample_values=sample)
    except (OSError, json.JSONDecodeError, UriTemplateError) as exc:
        print(json.dumps({"error": str(exc)}, indent=2), file=sys.stderr)
        return 1

    print(json.dumps(rep.to_dict(), indent=2))
    return 0 if rep.valid else 1


if __name__ == "__main__":
    raise SystemExit(main())
