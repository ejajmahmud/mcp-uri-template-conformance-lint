"""Core RFC-6570 Level 1-4 URI template parser, safe expander, and MCP resource linter."""
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import quote, unquote


SCHEME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*://")
MIME_RE = re.compile(r"^[a-zA-Z0-9!#$&^_.+-]+/[a-zA-Z0-9!#$&^_.+-]+(?:\s*;\s*[a-zA-Z0-9_.+-]+=[a-zA-Z0-9_.+\"-]+)*$")
VARNAME_RE = re.compile(r"^[A-Za-z0-9_](?:[A-Za-z0-9_.]|%[0-9A-Fa-f]{2})*$")

OPERATORS = {"", "+", "#", ".", "/", ";", "?", "&"}
RESERVED_OPERATORS = {"+", "#"}

OPERATOR_JOINER = {
    "": ",",
    "+": ",",
    "#": ",",
    ".": ".",
    "/": "/",
    ";": ";",
    "?": "&",
    "&": "&",
}

OPERATOR_PREFIX = {
    "": "",
    "+": "",
    "#": "#",
    ".": ".",
    "/": "/",
    ";": ";",
    "?": "?",
    "&": "&",
}

TRAVERSAL_MARKERS = ("..", "\\", "\x00")


class UriTemplateError(ValueError):
    """Raised when an RFC-6570 URI template or expansion input is malformed or unsafe."""


@dataclass(frozen=True)
class TemplateVariable:
    """Single variable specification inside an RFC-6570 expression."""

    name: str
    operator: str
    explode: bool = False
    max_length: Optional[int] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "operator": self.operator,
            "explode": self.explode,
            "max_length": self.max_length,
        }


@dataclass(frozen=True)
class TemplateLintFinding:
    """Single conformance or security finding for an MCP resource URI template."""

    code: str
    severity: str
    message: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "code": self.code,
            "severity": self.severity,
            "message": self.message,
        }


@dataclass
class TemplateLintReport:
    """Full lint result for an MCP resource template entry."""

    uri_template: str
    valid: bool
    rfc6570_level: int
    mime_type: str
    variables: List[TemplateVariable] = field(default_factory=list)
    expanded_sample: str = ""
    findings: List[TemplateLintFinding] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "uri_template": self.uri_template,
            "valid": self.valid,
            "rfc6570_level": self.rfc6570_level,
            "mime_type": self.mime_type,
            "variables": [v.to_dict() for v in self.variables],
            "expanded_sample": self.expanded_sample,
            "findings": [f.to_dict() for f in self.findings],
        }


def _scan_tokens(template: str) -> List[Tuple[str, str]]:
    """Split template into ('lit', text) and ('expr', body) tokens with balanced brace validation."""
    if not isinstance(template, str) or not template.strip():
        raise UriTemplateError("URI template must be a non-empty string.")
    tokens: List[Tuple[str, str]] = []
    i = 0
    n = len(template)
    while i < n:
        ch = template[i]
        if ch == "{":
            end = template.find("}", i + 1)
            if end == -1:
                raise UriTemplateError(f"Unclosed '{{' at offset {i} in '{template}'.")
            body = template[i + 1:end]
            if "{" in body or not body:
                raise UriTemplateError(f"Invalid RFC-6570 expression '{{{body}}}' at offset {i}.")
            tokens.append(("expr", body))
            i = end + 1
        elif ch == "}":
            raise UriTemplateError(f"Unmatched '}}' at offset {i} in '{template}'.")
        else:
            next_brace = template.find("{", i)
            next_close = template.find("}", i)
            stops = [p for p in (next_brace, next_close) if p != -1]
            stop = min(stops) if stops else n
            tokens.append(("lit", template[i:stop]))
            i = stop
    return tokens


def _parse_expression(body: str) -> Tuple[str, List[TemplateVariable]]:
    op = ""
    rest = body
    if body[0] in ("+", "#", ".", "/", ";", "?", "&"):
        op = body[0]
        rest = body[1:]
    elif not body[0].isalnum() and body[0] != "_":
        raise UriTemplateError(f"Unsupported RFC-6570 operator '{body[0]}' in '{{{body}}}'.")

    if not rest:
        raise UriTemplateError(f"Expression '{{{body}}}' has no variable list.")

    parsed_vars: List[TemplateVariable] = []
    for raw_spec in rest.split(","):
        if not raw_spec:
            raise UriTemplateError(f"Empty varspec in '{{{body}}}'.")
        explode = False
        max_len: Optional[int] = None
        varname = raw_spec
        if raw_spec.endswith("*"):
            explode = True
            varname = raw_spec[:-1]
        elif ":" in raw_spec:
            varname, len_str = raw_spec.split(":", 1)
            if not len_str.isdigit():
                raise UriTemplateError(f"Invalid prefix length in '{raw_spec}'.")
            max_len = int(len_str)
            if max_len < 1 or max_len > 9999:
                raise UriTemplateError(f"Prefix length {max_len} out of RFC-6570 bounds 1..9999.")

        if not VARNAME_RE.match(varname):
            raise UriTemplateError(f"Invalid RFC-6570 variable name '{varname}'.")
        parsed_vars.append(TemplateVariable(name=varname, operator=op, explode=explode, max_length=max_len))
    return op, parsed_vars


def parse_uri_template(template: str) -> Tuple[int, List[TemplateVariable]]:
    """Parse an RFC-6570 URI template and return (rfc6570_level, variables)."""
    tokens = _scan_tokens(template)
    variables: List[TemplateVariable] = []
    level = 1

    for kind, body in tokens:
        if kind != "expr":
            continue
        op, expr_vars = _parse_expression(body)
        variables.extend(expr_vars)

        has_mod = any(v.explode or v.max_length is not None for v in expr_vars)
        if has_mod:
            level = max(level, 4)
        elif len(expr_vars) > 1 or op in (".", "/", ";", "?", "&"):
            level = max(level, 3)
        elif op in ("+", "#"):
            level = max(level, 2)

    return level, variables


def _check_value_safety(name: str, value: str, operator: str) -> None:
    if "\x00" in value or "\\" in value:
        raise UriTemplateError(f"Unsafe control/backslash character in value for '{name}'.")
    decoded_once = unquote(value)
    decoded_twice = unquote(decoded_once)
    for candidate in (value, decoded_once, decoded_twice):
        parts = [p for p in re.split(r"[/?#]", candidate) if p]
        if ".." in parts or ".." in candidate:
            raise UriTemplateError(f"Path traversal '..' detected in variable '{name}'.")
    if operator != "+" and ("%2f" in value.lower() or "%5c" in value.lower()):
        raise UriTemplateError(f"Encoded slash bypass detected in variable '{name}'.")


def _encode_value(val: str, allow_reserved: bool) -> str:
    safe_chars = "-._~:/?#[]@!$&'()*+,;=" if allow_reserved else "-._~"
    return quote(val, safe=safe_chars)


def expand_uri_template(template: str, values: Dict[str, Any]) -> str:
    """Safely expand an RFC-6570 URI template with path-traversal protection."""
    tokens = _scan_tokens(template)
    out: List[str] = []
    allow_reserved_ops = RESERVED_OPERATORS

    for kind, body in tokens:
        if kind == "lit":
            if ".." in [seg for seg in body.split("/") if seg]:
                raise UriTemplateError("Literal '..' traversal segment is forbidden in template.")
            out.append(body)
            continue

        op, expr_vars = _parse_expression(body)
        allow_reserved = op in allow_reserved_ops
        named = op in (";", "?", "&")
        parts: List[str] = []

        for var in expr_vars:
            if var.name not in values or values[var.name] is None:
                continue
            raw_val = values[var.name]
            if isinstance(raw_val, (list, tuple)):
                items = [str(item) for item in raw_val]
                for item in items:
                    _check_value_safety(var.name, item, op)
                encoded_items = [_encode_value(item, allow_reserved) for item in items]
                if not encoded_items:
                    continue
                if var.explode and named:
                    parts.extend(f"{var.name}={e}" for e in encoded_items)
                elif named:
                    parts.append(f"{var.name}={','.join(encoded_items)}")
                else:
                    parts.append(OPERATOR_JOINER[op].join(encoded_items) if var.explode else ",".join(encoded_items))
            else:
                sval = str(raw_val)
                _check_value_safety(var.name, sval, op)
                if var.max_length is not None:
                    sval = sval[:var.max_length]
                enc = _encode_value(sval, allow_reserved)
                if named:
                    parts.append(f"{var.name}={enc}" if (enc or op in ("?", "&")) else var.name)
                else:
                    parts.append(enc)

        if parts:
            out.append(OPERATOR_PREFIX[op] + OPERATOR_JOINER[op].join(parts))

    return "".join(out)


def lint_resource_template(
    resource_template: Dict[str, Any],
    sample_values: Optional[Dict[str, Any]] = None,
) -> TemplateLintReport:
    """Validate an MCP resources/templates/list entry for RFC-6570, MIME, and safety."""
    if not isinstance(resource_template, dict):
        raise UriTemplateError("Resource template entry must be a dict.")

    uri_tpl = resource_template.get("uriTemplate", "")
    mime_type = str(resource_template.get("mimeType") or "").strip()
    findings: List[TemplateLintFinding] = []

    if not isinstance(uri_tpl, str) or not uri_tpl.strip():
        raise UriTemplateError("Resource template must define non-empty 'uriTemplate'.")

    level, variables = parse_uri_template(uri_tpl)

    if not SCHEME_RE.match(uri_tpl):
        findings.append(
            TemplateLintFinding(
                code="MISSING_URI_SCHEME",
                severity="error",
                message="uriTemplate must begin with an explicit URI scheme (e.g., file://, repo://, https://).",
            )
        )

    if ".." in uri_tpl or "\\" in uri_tpl:
        findings.append(
            TemplateLintFinding(
                code="UNSAFE_LITERAL_TRAVERSAL",
                severity="error",
                message="uriTemplate contains literal '..' or backslash characters.",
            )
        )

    if not mime_type:
        findings.append(
            TemplateLintFinding(
                code="MISSING_MIME_TYPE",
                severity="warning",
                message="MCP resource template omits 'mimeType' declaration.",
            )
        )
    elif not MIME_RE.match(mime_type):
        findings.append(
            TemplateLintFinding(
                code="INVALID_MIME_TYPE",
                severity="error",
                message=f"Invalid MIME type '{mime_type}'; expected RFC-6838 type/subtype.",
            )
        )
    elif mime_type.endswith("/*"):
        findings.append(
            TemplateLintFinding(
                code="WILDCARD_MIME_SUBTYPE",
                severity="warning",
                message=f"Wildcard MIME subtype '{mime_type}' weakens client content routing.",
            )
        )

    expanded = ""
    if sample_values is not None:
        try:
            expanded = expand_uri_template(uri_tpl, sample_values)
        except UriTemplateError as exc:
            findings.append(
                TemplateLintFinding(
                    code="UNSAFE_EXPANSION_SAMPLE",
                    severity="error",
                    message=str(exc),
                )
            )
    else:
        default_sample = {v.name: f"sample_{v.name}" for v in variables}
        expanded = expand_uri_template(uri_tpl, default_sample)

    return TemplateLintReport(
        uri_template=uri_tpl,
        valid=not any(f.severity == "error" for f in findings),
        rfc6570_level=level,
        mime_type=mime_type,
        variables=variables,
        expanded_sample=expanded,
        findings=findings,
    )
