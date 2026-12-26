"""Unit tests for mcp-uri-template-conformance-lint."""
import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from mcp_uri_template_conformance_lint import (
    UriTemplateError,
    expand_uri_template,
    lint_resource_template,
    parse_uri_template,
)
from mcp_uri_template_conformance_lint.cli import main as cli_main


class TestMcpUriTemplateConformanceLint(unittest.TestCase):
    def test_parses_rfc6570_levels_1_to_4(self) -> None:
        lvl1, _ = parse_uri_template("docs://{id}")
        lvl2, _ = parse_uri_template("repo://{owner}/{+path}")
        lvl3, _ = parse_uri_template("https://api.example/items{?page,limit}")
        lvl4, vars4 = parse_uri_template("https://api.example/items{/path*}/{name:4}")
        self.assertEqual(lvl1, 1)
        self.assertEqual(lvl2, 2)
        self.assertEqual(lvl3, 3)
        self.assertEqual(lvl4, 4)
        self.assertTrue(vars4[0].explode)
        self.assertEqual(vars4[1].max_length, 4)

    def test_expands_query_and_prefix_modifiers(self) -> None:
        out = expand_uri_template(
            "https://api.example/{ver:2}/search{?q,tag*}",
            {"ver": "2026", "q": "hello world", "tag": ["mcp", "ai"]},
        )
        self.assertEqual(out, "https://api.example/20/search?q=hello%20world&tag=mcp&tag=ai")

    def test_blocks_path_traversal_and_encoded_bypass(self) -> None:
        with self.assertRaises(UriTemplateError):
            expand_uri_template("file:///repo/{path}", {"path": "../secret.txt"})
        with self.assertRaises(UriTemplateError):
            expand_uri_template("file:///repo/{+path}", {"path": "%2e%2e/%2e%2e/etc/shadow"})
        with self.assertRaises(UriTemplateError):
            expand_uri_template("file:///repo/{path}", {"path": "a%2fb"})

    def test_lint_valid_and_invalid_mime_types(self) -> None:
        good = lint_resource_template({"uriTemplate": "docs://{slug}", "mimeType": "text/markdown"})
        self.assertTrue(good.valid)

        bad = lint_resource_template({"uriTemplate": "docs://{slug}", "mimeType": "not_a_mime"})
        self.assertFalse(bad.valid)
        self.assertIn("INVALID_MIME_TYPE", {f.code for f in bad.findings})

    def test_unbalanced_braces_raise_error(self) -> None:
        with self.assertRaises(UriTemplateError):
            parse_uri_template("docs://{unclosed")
        with self.assertRaises(UriTemplateError):
            parse_uri_template("docs://{}")

    def test_cli_demo_and_input(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli_main(["--demo"])
        self.assertEqual(rc, 0)
        data = json.loads(buf.getvalue())
        self.assertEqual(len(data["results"]), 2)
        self.assertFalse(data["results"][1]["report"]["valid"])

        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "tpl.json"
            p.write_text(json.dumps({"uriTemplate": "ui://app/{id}", "mimeType": "text/html"}), encoding="utf-8")
            buf2 = io.StringIO()
            with redirect_stdout(buf2):
                rc2 = cli_main(["--input", str(p)])
            self.assertEqual(rc2, 0)
            self.assertTrue(json.loads(buf2.getvalue())["valid"])


if __name__ == "__main__":
    unittest.main()
