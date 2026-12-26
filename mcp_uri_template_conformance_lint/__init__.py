"""MCP URI Template Linter for RFC-6570 Level 1-4 conformance and traversal safety."""
from .core import (
    TemplateLintFinding,
    TemplateLintReport,
    TemplateVariable,
    UriTemplateError,
    expand_uri_template,
    lint_resource_template,
    parse_uri_template,
)

__version__ = "0.1.0"
__all__ = [
    "TemplateLintFinding",
    "TemplateLintReport",
    "TemplateVariable",
    "UriTemplateError",
    "expand_uri_template",
    "lint_resource_template",
    "parse_uri_template",
]
