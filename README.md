# MCP URI Template Linter ⚡

<p align="center">
  <img src="assets/architecture.svg" alt="MCP URI Template Linter Architecture" width="100%">
</p>

<p align="center">
  <a href="https://github.com/ejajmahmud/mcp-uri-template-conformance-lint/releases"><img src="https://img.shields.io/github/v/release/ejajmahmud/mcp-uri-template-conformance-lint?color=blue&label=version" alt="GitHub release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="License: MIT"></a>
  <a href="https://www.python.org/"><img src="https://img.shields.io/badge/python-3.9+-3776AB.svg?style=flat&logo=python&logoColor=white" alt="Python 3.9+"></a>
  <a href="https://github.com/ejajmahmud/mcp-uri-template-conformance-lint/actions"><img src="https://img.shields.io/badge/tests-passing-brightgreen.svg" alt="Tests"></a>
</p>

**MCP URI Template Linter** is a production-ready developer tool and connector: Lints RFC-6570 MCP resource URI templates, blocks path escapes, and validates MIME types.

---

## 🚀 Problem Statement

MCP servers advertise parameterized resources via resources/templates/list using RFC-6570 URI templates, where malformed brace operators, missing MIME types, or unsanitized template expansions expose servers to path-traversal escapes like .. and %2e%2e%2f.

---

## ⚡ Architecture Flow

```mermaid
flowchart LR
    Tpl["MCP Resource Template"] --> Parse["RFC-6570 Parser"]
    Parse --> Lvl["Level 1-4 Classifier"]
    Parse --> Mime["MIME Type Checker"]
    Parse --> Exp["Safe Variable Expander"]
    Exp --> Trav["Path Traversal Guard"]
    Lvl --> Out["TemplateLintReport"]
    Mime --> Out
    Trav --> Out
```

---

## 📊 Performance Benchmarks

| Metric | String `.format()` | Ad-Hoc Regex | MCP URI Template Linter | Improvement |
|---|---|---|---|---|
| RFC-6570 Coverage | Level 1 only | Broken on operators | Full Level 1-4 + `:max`/`*` | **Spec-compliant** |
| Path Traversal Blocking | None | Literal `..` only | Decoded `%2e`/`%2f`/`\` check | **Blocks encoded bypass** |
| MIME Declaration Check | Ignored | Non-empty check | RFC-6838 type/subtype | **Clean client routing** |

---

## 🛠️ Installation & Quickstart

```bash
pip install mcp_uri_template_conformance_lint
```

### Python API

```python
from mcp_uri_template_conformance_lint import expand_uri_template, lint_resource_template

tpl = {
    "uriTemplate": "repo://{owner}/{repo}/blob/{+path}",
    "name": "repo-file",
    "mimeType": "text/plain",
}
report = lint_resource_template(tpl, sample_values={"owner": "acme", "repo": "core", "path": "src/app.py"})
print(report.valid, report.rfc6570_level, report.expanded_sample)
```

### CLI Usage

```bash
mcp-uri-template-conformance-lint --help
```

---

## 📄 License

MIT License © 2026 Ejaj Mahmud
