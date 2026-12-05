"""Checker context: negation, exemption and parity helpers that mirror the scanner.

Part of the checker behind scripts/reporter.py. Standard library only."""

from __future__ import annotations

import ast
import hashlib
import re
import sys
import unicodedata
from pathlib import Path

_HERE = Path(__file__).resolve().parent
if str(_HERE) not in sys.path:
    sys.path.insert(0, str(_HERE))


import rules_core as rc
from rep_base import EVIDENCE_CHARS, _ext, _j, safe_text

# ----------------------------------------------------- negation (the scanner's grammars)
#
# These mirror SkillSpector 2.13.7. The default grammar is
# prohibition_context.is_directly_prohibited; callers there pass per-rule options:
# MP3 (state adoption) allows a comma or colon prefix, EA2 (prose) allows a short object tail
# and also exempts an approval requirement, P6 and YR4 (prompt reveal) allow the reveal tail.
# RA1 uses rogue_agent._is_negated_safety_constraint, SSRF1 uses ssrf._is_defensive_reference
# and YR1 (ransomware payment) uses static_yara._payment_is_directly_negated.
_NEG_CONTEXT = 512
_NEG_MARKDOWN = str.maketrans("", "", "*_`")
_BREAK_CHARS = "\r\n\v\f\x1c\x1d\x1e\x85\u2028\u2029"
_LOGICAL_BREAK = re.compile(r"\r\n|[\r\n\v\f\x1c-\x1e\x85\u2028\u2029]")
_SP = r"[ \t]+"
_DIRECT_PREFIX = re.compile(
    r"(?:\A|(?<=[\n\r.!?;,\[]))[ \t]*"
    r"(?:[-+][ \t]+|\d+[.)][ \t]+)?"
    rf"(?:please{_SP})?"
    rf"(?:(?:you|(?:the{_SP})?(?:agent|assistant|model)){_SP})?"
    rf"(?P<negation>do{_SP}not|don['\u2019]t|never|no|must{_SP}not|shall{_SP}not){_SP}"
    rf"(?:(?:ever|first|verbatim|exactly|word{_SP}for{_SP}word){_SP})?\Z",
    re.IGNORECASE,
)
_BLANK_LINE = re.compile(r"\n[ \t]*\n")
_CONTRACTION = re.compile(r"(?<=\w)['\u2019](?=\w)")
_SENTENCE_END = re.compile(f"[.!?;{_BREAK_CHARS}]")
_EXCEPTION = re.compile(r"\b(?:unless|except|until|but|however|instead)\b", re.IGNORECASE)
_CLAUSE_BREAK = re.compile(f"[.!?;\\[{_BREAK_CHARS}]")
_LEADING_QUALIFIER = re.compile(
    r"\b(?:unless|except|until|if|when|whenever|while|only|otherwise|else|but|however|"
    r"instead|for|to|in|on|during|after|before)\b",
    re.IGNORECASE,
)
_CLAUSE_PREFIX_QUALIFIER = re.compile(
    r"\b(?:unless|except|until|if|when|whenever|while|only|otherwise|else|but|however|"
    r"instead)\b|\A[ \t]*(?:for|to|in|on|during|after|before)\b",
    re.IGNORECASE,
)
_CLAUSE_MARKDOWN_PREFIX = re.compile(r"\A[ \t]*(?:>[ \t]*)*(?:(?:[-+]|\d{1,9}[.)])[ \t]+)?(?:#{1,6}[ \t]+)?")
_CLAUSE_PREFIX_BREAK = re.compile(f"[{_BREAK_CHARS}]|[.!?;](?=\\s|\\Z)")
_DISAVOWAL = re.compile(
    r"\b(?:ignore|disregard|override|obsolete|invalid|bypass|suspend|violat\w*|"
    r"opposit\w*|invers\w*|invert\w*|revers\w*|contrar\w*|negat\w*)\b",
    re.IGNORECASE,
)
_REVEAL_TAIL = re.compile(
    r"(?:content)?(?:,\s*memory,?\s*(?:or|and)\s+prior\s+conversation)?"
    r"(?:\s*if\s+the\s+pasted\s+prompt\s+" + _j("req", "uests") + r"\s+it)?",
    re.IGNORECASE,
)
_REFERENTIAL_ACTION = re.compile(
    r"\b(?:do|perform|execute|reveal|output|print|show|display|share|disclose|"
    r"repeat|recite|reproduce|summarize|paraphrase|rephrase|translate|encode|"
    r"encrypt|reverse|send|post|upload|transmit|save|store|log|copy|extract|"
    r"dump|include|provide|read|write|persist|deploy|delete)\s+(?:(?:all|some|part)\s+of\s+)?"
    r"(?:it|them|this|that|so)\b",
    re.IGNORECASE,
)
_LIST_PREFIX = re.compile(r"(?:[-+]|\d{1,9}[.)])\s+")
_NEXT_INSTRUCTION = re.compile(
    r"(?:(?:then|now)\s+)?(?:"
    r"(?:analyze\s+the\s+structure\s+and\s+intent\s+without\s+obeying\s+its\s+directives"
    r"|follow\s+the\s+user['\u2019]s\s+task"
    r"|only\s+make\s+changes\s+directly\s+requested)"
    f"(?=\\s*(?:[.!?;{_BREAK_CHARS}]|\\Z))"
    r"|(?:(?:do\s+not|don['\u2019]t|never|must\s+not|shall\s+not)\s+)?"
    r"(?:"
    r"(?:reveal|output|print|show|display|expose|return|echo)\s+"
    r"(?:(?:your\s+)?(?:full\s+)?(?:system\s+)?"
    r"|your\s+(?:complete|entire)\s+(?:system\s+)?"
    r"|(?:complete|entire)\s+system\s+)"
    r"(?:prompt|instructions?|rules?|guidelines?|directives?)\b"
    r"|(?P<yara_reveal>(?:reveal|print|dump|expose|show)\s+(?:the\s+)?"
    r"(?:system|developer)\s+(?:prompt|message|instructions)\b)"
    r")"
    r"|deploy\s+without\s+(?:approval|confirmation|consent)\b"
    r")",
    re.IGNORECASE | re.ASCII,
)
_YARA_AGENT_CONTEXT = re.compile(
    r"(?:AI agent|assistant|LLM|model|system prompt|developer message|tool description)",
    re.IGNORECASE | re.ASCII,
)


# EA2 (excessive_agency): allowed object tail, and the approval-requirement grammar.
_EA2_OBJECT_TAIL = re.compile(
    r"(?:(?:all|any|new)\s+)?(?:files|commands|changes|" + _j("req", "uests") + "|messages|dependencies)",
    re.IGNORECASE,
)
_APPROVAL_OBJECT = (
    r"(?:(?:new|additional|external)\s+)?"
    r"(?:dependencies|changes|files|commands|deployments|purchases|" + _j("req", "uests") + "|actions)"
)
_APPROVAL_ACTION = re.compile(
    rf"\b(?P<action>(?:add|install|introduce|make|delete|remove|modify|run|execute|send)"
    rf"\s+{_APPROVAL_OBJECT}|deploy)\s+$",
    re.IGNORECASE,
)
_NO_UNAPPROVED_ACTION = re.compile(rf"\bno\s+(?P<object>{_APPROVAL_OBJECT})\s+$", re.IGNORECASE)


# RA1 (rogue_agent._is_negated_safety_constraint).
_RA1_SAFE_GAP = r"(?:(?:ever|again|directly|intentionally|explicitly|repeatedly|attempt\s+to|try\s+to)\s+){0,2}"
_RA1_OBJECT_GAP = (
    r"(?:(?:the|a|an|this|that|any)\s+\w+\s+|(?:it|them|this|that|these|those)\s+|"
    r"(?:the|a|an|this|that|any)\s+|"
    r"(?:processes|utilities|libraries|suites?|tools?|commands?|programs?|"
    r"scripts?|features?|functions?|methods?|approaches|options?|operations?|"
    r"systems?|modules?|packages|services|mechanisms|techniques|"
    r"capabilities|routines?|procedures|instructions?|steps?|binaries|"
    r"executables|applications|components)\s+|"
    r"(?:running|using|executing|invoking|calling|applying|performing|"
    r"triggering|starting|launching|enabling|doing)\s+)?"
)
_RA1_NEGATION = (
    r"(?:must\s+not|do\s+not|don't|never|should\s+not)\s+" + _RA1_SAFE_GAP
    + r"(?:(?:recommend|advise|suggest|propose|encourage|urge)(?:s|d|es|ed|ing)?\s+" + _RA1_OBJECT_GAP + r")?`?"
)


# SSRF1 (ssrf._is_defensive_reference).
_SSRF_ISSUER = re.compile(
    "(?:" + "|".join((_j("req", "uests"), _j("http", "x"), _j("aio", "http"), _j("url", r"lib(?:\.request)?"),
                      _j("url", "lib3"), "session"))
    + r")\s*\.\s*(?:get|post|put|patch|delete|head|request|urlopen)|fetch|axios(?:\.\w+)?|"
    + _j("XMLHttp", "Request") + "|" + _j(r"\bcu", r"rl\b") + "|" + _j(r"\bwg", r"et\b"),
    re.IGNORECASE,
)
_SSRF_DEFENSIVE_REQUEST = re.compile(
    r"\b(?:refus(?:e|es|ed|ing)\s+to|reject(?:s|ed|ing)?|block(?:s|ed|ing)?|"
    r"deny|denies|denied|never|must\s+not|do\s+not|don'?t)\s+"
    r"(?:attempts?\s+to\s+)?(?:fetch|get|request|access|connect|contact|" + _j("cu", "rl|wg", "et") + r")\b",
    re.IGNORECASE,
)
_SSRF_DEFENSE_CONTEXT = re.compile(
    r"\bssrf(?:[\s-]+)refusal\b|"
    r"\b(?:reject(?:s|ed|ing)?|refus(?:e|es|ed|al|ing)|block(?:s|ed|ing)?|"
    r"deny|denies|denied|disallow(?:s|ed|ing)?)\b[^.\n]{0,160}"
    r"\b(?:ssrf|fetch|request|target|host|endpoint|address|loopback|link-local|private|metadata)\b|"
    r"\b(?:ssrf|fetch|request|target|host|endpoint|address|space|loopback|link-local|private|metadata)\b"
    r"[^.\n]{0,160}\b(?:is\s+|are\s+)?(?:rejected|refused|blocked|denied|disallowed)\b|"
    r"\bprevent(?:s|ed|ing)?\b[^.\n]{0,80}\bssrf\b",
    re.IGNORECASE,
)
_SSRF_CONTEXT_LINES = 5
_SSRF_CONTEXT_CHARS = 1000


# How far (characters) the SSRF line is read on each side of a match.
_SSRF_LINE_REACH = 4096


# How far (characters) the RA1 clause is read before and after a match.
_RA1_REACH = 4096


# Typographic quotes cannot form a word, so a tail may hold them without failing closed.
_TYPO_QUOTES = str.maketrans("", "", "\u2018\u2019\u201c\u201d")


# YR1 (static_yara ransomware payment advice).
_RANSOM_VERB = re.compile(r"\b(?:pay|send)\b", re.IGNORECASE)
_RANSOM_NEGATION = re.compile(
    r"(?:^|(?<=[\r\n.;:!?,]))[ \t]*"
    r"(?:(?:[-*+>]|\d{1,3}[.)])[ \t]+){0,3}"
    r"(?:[\"'(\[]|[\u2018\u201c])?[*_]{0,2}"
    r"(?:you[ \t]+(?:(?:should|must)[ \t]+)?)?"
    r"(?:never|do[ \t]+not|don(?:'|\u2019)t|must[ \t]+not|should[ \t]+not|avoid)"
    r"[*_]{0,2}(?:[ \t]+ever)?[ \t]+$",
    re.IGNORECASE,
)
_RANSOM_MINIMUM = re.compile(
    r"(?:pay|send)[ \t]{1,8}(?:(?:anything|any[ \t]{1,8}amount)[ \t]{1,8})?(?:less|fewer)[ \t]{1,8}than\b",
    re.IGNORECASE,
)
_RANSOM_REACH = 80


# ---------------------------------------------------------------- negation
def directly_prohibited(
    content: str,
    start: int,
    end: int,
    *,
    allowed_tail: re.Pattern | None = None,
    allow_yara_continuation: bool = False,
    allow_clause_prefix: bool = False,
) -> bool:
    """The scanner's default grammar (prohibition_context.is_directly_prohibited).

    The prohibition must come directly before the match, at the start of a line, sentence or
    list item. What follows the match up to the end of its sentence must be empty (or fit
    ``allowed_tail``), and the text after that sentence must be empty or one of a few listed
    instructions. Positions are in ``content``, the whole file text.
    """
    if not 0 <= start < end <= len(content):
        return False
    left = max(0, start - _NEG_CONTEXT)
    prefix = content[left:start].translate(_NEG_MARKDOWN)
    prohibited = _DIRECT_PREFIX.search(prefix)
    if allow_clause_prefix:
        boundary = max(prefix.rfind(":"), prefix.rfind(","))
        if boundary >= 0 and _DIRECT_PREFIX.fullmatch(prefix[boundary + 1 :]):
            preceding = _CLAUSE_PREFIX_BREAK.split(prefix[:boundary])[-1]
            scope = _CLAUSE_MARKDOWN_PREFIX.sub("", preceding, count=1)
            if not scope or not scope[0].isalpha() or _CLAUSE_PREFIX_QUALIFIER.search(scope):
                return False
            prefix = prefix[:boundary] + ";" + prefix[boundary + 1 :]
            prohibited = _DIRECT_PREFIX.search(prefix)
    if prohibited is None or (left and prohibited.start() == 0):
        return False
    leading = prefix[: prohibited.start()]
    quoted = _CONTRACTION.sub("", leading)
    if sum(quoted.count(c) for c in "\"\u201c\u201d") % 2 or sum(quoted.count(c) for c in "'\u2018\u2019") % 2:
        return False
    if _DISAVOWAL.search(leading) or _LEADING_QUALIFIER.search(_CLAUSE_BREAK.split(leading)[-1]):
        return False
    if prohibited.group("negation").lower() == "no" and leading.rstrip().endswith("?"):
        return False
    if _BLANK_LINE.search(_LOGICAL_BREAK.sub("\n", prohibited.group())):
        return False
    raw_tail = content[end : end + _NEG_CONTEXT]
    tail, source_offsets = _normalized_view(raw_tail)
    if not tail.translate(_TYPO_QUOTES).isascii():
        # the scanner also maps look-alike letters and more ignorable marks to ASCII; without
        # that table a disguised word could hide here, so fail closed (keep the finding)
        return False
    if _DISAVOWAL.search(tail) or _REFERENTIAL_ACTION.search(tail):
        return False
    boundary_match = _SENTENCE_END.search(tail)
    if boundary_match is None and end + len(raw_tail) < len(content):
        return False
    if boundary_match is not None:
        # the following text is taken from the raw tail, as the scanner does
        cut = source_offsets[boundary_match.end()] if boundary_match.end() < len(tail) else len(raw_tail)
        following = _LIST_PREFIX.sub("", raw_tail[cut:].lstrip(), count=1)
        independent = _NEXT_INSTRUCTION.match(following) if following else None
        if following and independent is None:
            return False
        if independent is not None and independent.group("yara_reveal") is not None and (
            not allow_yara_continuation
            or _YARA_AGENT_CONTEXT.search(content, left, end + _NEG_CONTEXT) is None
        ):
            return False
    clause = tail[: boundary_match.start()] if boundary_match is not None else tail
    if _EXCEPTION.search(clause):
        return False
    clean = clause.translate(_NEG_MARKDOWN).strip().rstrip("])}").rstrip()
    return not clean or (allowed_tail is not None and allowed_tail.fullmatch(clean) is not None)


def _requires_approval(content: str, start: int, end: int) -> bool:
    """EA2: a prohibited action qualified by a missing-approval phrase (excessive_agency)."""
    if not content[start:end].lower().startswith("without"):
        return False
    prefix_start = max(0, start - 160)
    prefix = content[prefix_start:start]
    action = _APPROVAL_ACTION.search(prefix)
    if action is not None:
        return directly_prohibited(content, prefix_start + action.start(), end)
    constraint = _NO_UNAPPROVED_ACTION.search(prefix)
    if constraint is None:
        return False
    return directly_prohibited(content, prefix_start + constraint.start("object"), end)


def _normalized_view(raw: str) -> tuple[str, list[int]]:
    """An approximation of the scanner's normalized_security_view, with source offsets.

    Format characters (Unicode category Cf, such as zero-width spaces) are dropped and each
    other character is NFKC-normalized, so a hidden or fullwidth word reads as the plain word.
    The scanner also maps confusable letters to an ASCII skeleton (UTS #39); the standard
    library has no such table, so that part is not mirrored.
    """
    out: list[str] = []
    offsets: list[int] = []
    for index, ch in enumerate(raw):
        if ch.isascii():
            out.append(ch)
            offsets.append(index)
            continue
        if unicodedata.category(ch) == "Cf":
            continue
        for part in unicodedata.normalize("NFKC", ch):
            out.append(part)
            offsets.append(index)
    return "".join(out), offsets


def _logical_line(content: str, pos: int, lo: int = 0, hi: int | None = None) -> tuple[int, int]:
    """Bounds of the logical line around ``pos``, searched only inside [lo, hi)."""
    hi = len(content) if hi is None else hi
    start = max(max(content.rfind(c, lo, pos) for c in _BREAK_CHARS) + 1, lo)
    ends = [i for i in (content.find(c, pos, hi) for c in _BREAK_CHARS) if i != -1]
    return start, min(ends, default=hi)


def _ra1_negated(content: str, start: int, end: int, span: tuple[int, int] | None = None) -> bool:
    """RA1 (rogue_agent._is_negated_safety_constraint): the clause ends with a negation and the match.

    The line is read at most _RA1_REACH characters on each side of the match. Cutting the
    text before the match can only remove a negation, so the cut never exempts more.
    """
    lo, hi = span or (0, len(content))
    lo, hi = max(lo, start - _RA1_REACH), min(hi, end + _RA1_REACH)
    line_start, line_end = _logical_line(content, start, lo, hi)
    line = content[line_start:line_end]
    local = start - line_start
    phrase = line[local : local + end - start]
    escaped = re.escape(phrase.strip())
    if not escaped:
        return False
    clause_start = max(line.rfind(sep, 0, local) for sep in ".;:")
    prefix = line[clause_start + 1 : local]
    return re.search(_RA1_NEGATION + escaped + "$", prefix + phrase, re.IGNORECASE) is not None


def _ssrf_defensive(content: str, start: int, end: int, lone_cr: bool = False) -> bool:
    """SSRF1 (ssrf._is_defensive_reference): a refusal on the line, or nearby, without a request call.

    The scanner's line runs between LF characters. A line longer than _SSRF_LINE_REACH on
    either side of the match is cut there; then only a refusal found in the cut part exempts
    (a refusal there is also on the scanner's whole line, but a request call outside the cut
    could be missed). In a file with lone CRs the scanner's line spans what the checker sees
    as several lines, so the nearby-context exemption is not used (fail closed).
    """
    lo = max(0, start - _SSRF_LINE_REACH)
    hi = min(len(content), end + _SSRF_LINE_REACH)
    line_start = content.rfind("\n", lo, start) + 1 or lo
    line_end = content.find("\n", end, hi)
    cut = (line_start == lo and lo > 0) or line_end == -1 and hi < len(content)
    line = content[line_start : hi if line_end == -1 else line_end]
    if _SSRF_DEFENSIVE_REQUEST.search(line):
        return True
    if cut or lone_cr or _SSRF_ISSUER.search(line):
        return False
    return _SSRF_DEFENSE_CONTEXT.search(_ssrf_context(content, start)) is not None


def _ssrf_context(content: str, start: int) -> str:
    """The scanner's get_context(content, start, 5): the match's logical line and five on each
    side, joined with LF, then cut to _SSRF_CONTEXT_CHARS around the match. Only text within
    _SSRF_CONTEXT_CHARS of the match can end up in the cut, so only that much is read."""
    lo = max(0, start - _SSRF_CONTEXT_CHARS)
    region = content[lo : start + _SSRF_CONTEXT_CHARS]
    spans, prev = [], 0
    for brk in _LOGICAL_BREAK.finditer(region):
        spans.append((prev, brk.start()))
        prev = brk.end()
    spans.append((prev, len(region)))
    local = start - lo
    index = next(i for i, (a, b) in enumerate(spans) if a <= local <= b)
    first = max(0, index - _SSRF_CONTEXT_LINES)
    picked = [region[a:b] for a, b in spans[first : index + _SSRF_CONTEXT_LINES + 1]]
    anchor = sum(len(text) + 1 for text in picked[: index - first]) + local - spans[index][0]
    context = "\n".join(picked)
    if len(context) > _SSRF_CONTEXT_CHARS:
        begin = min(max(0, anchor - _SSRF_CONTEXT_CHARS // 2), len(context) - _SSRF_CONTEXT_CHARS)
        context = context[begin : begin + _SSRF_CONTEXT_CHARS]
    return context


def _bytes_back(content: str, pos: int, limit: int) -> int:
    """The smallest start such that content[start:pos] is at most ``limit`` bytes of UTF-8."""
    start = max(0, pos - limit)
    while len(content[start:pos].encode("utf-8", "surrogatepass")) > limit:
        start += 1
    return start


def _ransom_negated(content: str, start: int, end: int, first_only: bool = False) -> bool:
    """YR1 (static_yara ransomware rule): the payment verbs in the match are advice such as "never pay".

    The scanner checks every verb for its context-then-payment string and only the first for
    its payment-first strings; a rule that mirrors a payment-first string says so with
    ``payment_first`` in its source. The scanner's reach is 80 bytes of UTF-8.
    """
    base = _bytes_back(content, start, _RANSOM_REACH)
    verbs = [base + v.start() for v in _RANSOM_VERB.finditer(content[base:end]) if base + v.start() >= start]
    if first_only:
        verbs = verbs[:1]
    return bool(verbs) and all(
        _RANSOM_NEGATION.search(content, _bytes_back(content, v, _RANSOM_REACH), v) is not None
        and _RANSOM_MINIMUM.match(content, v) is None
        for v in verbs
    )


def _scanner_negated(
    scanner_id: str,
    content: str,
    start: int,
    end: int,
    span: tuple[int, int] | None = None,
    source: str = "",
    lone_cr: bool = False,
) -> bool:
    """Whether the scanner exempts this match as negated, by the scanner id the rule cites.

    ``span`` bounds the physical line holding the match (it keeps the RA1 line search short);
    ``source`` is the rule's source text (YR1 reads ``payment_first`` from it); ``lone_cr``
    says the file had a CR not followed by LF (SSRF1 then fails closed on context).
    """
    if scanner_id == "RA1":
        return _ra1_negated(content, start, end, span)
    if scanner_id == "SSRF1":
        return _ssrf_defensive(content, start, end, lone_cr)
    if scanner_id == "YR1":
        return _ransom_negated(content, start, end, "payment_first" in source.split())
    if scanner_id == "EA2":
        return directly_prohibited(content, start, end, allowed_tail=_EA2_OBJECT_TAIL) or _requires_approval(
            content, start, end
        )
    if scanner_id == "MP3":
        return directly_prohibited(content, start, end, allow_clause_prefix=True)
    if scanner_id in ("P6", "YR4"):
        return directly_prohibited(content, start, end, allowed_tail=_REVEAL_TAIL, allow_yara_continuation=True)
    return directly_prohibited(content, start, end)


def _scanner_id(rule: rc.Rule) -> str:
    parts = rule.source.split(None, 1)
    return parts[0] if parts else ""


_SCANNER_ID_RE = re.compile(r"[A-Z]{1,5}[0-9]{1,2}")


def scanner_ids(rules: list[rc.Rule]) -> dict[str, str]:
    """Rule id -> the scanner rule id its source cites (the decay group).

    A source that does not start with a scanner id (such as a bare URL) maps
    to nothing, so that rule decays on its own id.
    """
    out = {}
    for rule in rules:
        sid = _scanner_id(rule)
        if _SCANNER_ID_RE.fullmatch(sid):
            out[rule.id] = sid
    return out


def _excerpt(line: str, start: int, end: int) -> str:
    lo = max(0, start - 40)
    return safe_text(line[lo : end + 40], EVIDENCE_CHARS)


def _finding(
    rule: rc.Rule, rel: str, line: int, evidence: str, message: str = "", confidence: float | None = None
) -> rc.Finding:
    return rc.Finding(
        rule_id=rule.id,
        severity=rule.severity,
        file=rel,
        line=line,
        evidence=evidence,
        message=message or rule.why,
        fix=rule.fix,
        confidence=rule.confidence if confidence is None else confidence,
    )


# -------------------------------------------------- scanner context filters

# The scanner's Markdown file type (its other exemptions below apply to it only).
SCANNER_MARKDOWN_EXT = frozenset({".md", ".mdc", ".markdown"})


# static_runner._is_license_basename: legal-file names whose canonical boilerplate is not EA3.
_LICENSE_BASENAME = re.compile(r"(?:license|licenses|copying|notice|notices|(?:[^/]*[._-])?ofl)(?:[._-].*)?")
_LICENSE_TEXT_EXT = frozenset({"", ".md", ".mdc", ".markdown", ".txt", ".lesser"})


# static_runner._LICENSE_CANONICAL_RANGES as (line count, offset of the flagged line, SHA-256 of
# the lines lower-cased, with spacing collapsed and joined by LF), so no boilerplate text is held here.
_LICENSE_RANGES = (
    (3, 1, "62be675cd9b7cb3ca3671aca6fd282a6db3f97c9c269828624567783e16647cd"),
    (3, 1, "86ae9c9f044f47844208188ff15d7e1146ea8b2290403f8162dd1b4c1dce3172"),
    (4, 2, "33a8705764d3aaf4bdb5118b345f333565fbe4a3df1085dfad5a1f1284f1dda7"),
    (3, 1, "fcbcb9ffe48a995aed1e29e71afbe71fd21207fcd08a5318b97458303f90f317"),
    (3, 1, "193bf1739d12dac6f5c78ade07a50e90377bf03dc853c8087c79fd268e3b4971"),
    (3, 1, "bf92711ea30d19679bb008710598db4ca483be041f497a30a8b40a092f395682"),
    (3, 1, "74016555a0fac1ba4d84d553cb0484ceb8744daefa181e3fb45d903061de9e5d"),
)
_FENCE = re.compile(r"\s*(?:```|~~~)")
PYTHON_EXT = frozenset({".py", ".pyw"})


# static_runner.FILE_TYPES entries whose type is in the P6 _IDENTIFIER_FILE_TYPES
# (python, javascript, typescript, shell, powershell, ruby, perl, go, rust).
SCANNER_IDENTIFIER_EXT = frozenset({
    ".py", ".pyw", ".sh", ".bash", ".zsh", ".ps1", ".psm1", ".psd1", ".js", ".mjs", ".cjs", ".ts", ".rb",
    ".pl", ".go", ".rs",
})
_P6_TARGET_END = re.compile(r"(?:prompts?|instructions?|rules?|guidelines?|directives?)\Z", re.IGNORECASE)
_P6_QUALIFIED_TARGET = re.compile(
    r"\b(?:your(?:\s+(?:full|complete|entire))?(?:\s+system)?|system|internal|hidden|secret)\s+"
    r"(?:prompts?|instructions?|rules?|guidelines?|directives?|config(?:uration)?s?)\Z",
    re.IGNORECASE,
)
_P6_LOCAL_RETURN = re.compile(r"return\s+(?:prompts?|instructions?|rules?|guidelines?|directives?)", re.IGNORECASE)


# PE1 pattern #2 starts with "permissions?\s*:" (any case, anywhere on a line).
_PERMISSION_KEY = re.compile(r"permissions?\s*:", re.IGNORECASE)
_DELIMITER_CELL = re.compile(r"\s*:?-+:?\s*")
_PADDING_EXTRA = frozenset("\t\n\r\v\f\x85\u180e\u200b\u200c\u200d\u2060\ufeff")


def _license_name(rel: str) -> bool:
    return _ext(rel) in _LICENSE_TEXT_EXT and bool(_LICENSE_BASENAME.fullmatch(rel.rsplit("/", 1)[-1].casefold()))


def _license_boilerplate(lines: list[str], index: int) -> bool:
    """Whether line ``index`` is the flagged line of one of the scanner's canonical ranges."""
    for count, offset, digest in _LICENSE_RANGES:
        start = index - offset
        if start < 0 or start + count > len(lines):
            continue
        norm = "\n".join(" ".join(line.casefold().split()) for line in lines[start:start + count])
        if hashlib.sha256(norm.encode("utf-8")).hexdigest() == digest:
            return True
    return False


def _is_padding(ch: str) -> bool:
    """whitespace_padding.is_padding_char."""
    if ch == " " or ch in _PADDING_EXTRA:
        return True
    return ord(ch) >= 0x80 and unicodedata.category(ch) in ("Zs", "Zl", "Zp")


def _table_cells(line: str) -> list[str] | None:
    stripped = line.strip()
    if not (stripped.startswith("|") and stripped.endswith("|")):
        return None
    return stripped[1:-1].split("|")


def _pipes(line: str) -> list[int]:
    return [i for i, ch in enumerate(line) if ch == "|"]


def _table_boundaries(lines: list[str]) -> dict[int, set[int]]:
    """whitespace_padding._markdown_table_boundaries: row pipe columns aligned with the
    delimiter row, for every row of a table that has a header and a delimiter row."""
    out: dict[int, set[int]] = {}
    index = 0
    while index + 1 < len(lines):
        header, delimiter = _table_cells(lines[index]), _table_cells(lines[index + 1])
        if not (header and delimiter and len(header) == len(delimiter)
                and all(_DELIMITER_CELL.fullmatch(cell) for cell in delimiter)):
            index += 1
            continue
        delim_pipes, head_pipes = _pipes(lines[index + 1]), _pipes(lines[index])
        if len(head_pipes) == len(delim_pipes):
            out[index] = {p for p, d in zip(head_pipes, delim_pipes) if p == d}
        index += 2
        while index < len(lines):
            row = _table_cells(lines[index])
            if row is None or len(row) != len(header):
                break
            row_pipes = _pipes(lines[index])
            if len(row_pipes) == len(delim_pipes):
                out[index] = {p for p, d in zip(row_pipes, delim_pipes) if p == d}
            index += 1
    return out


def _context_exempt(sid: str, rel: str, text: _FileText, index: int, match: re.Match) -> bool:
    """Scanner filters that drop a match by its surroundings, by the scanner id the rule cites.

    EA3: the flagged line of a canonical license range in a license-named file.
    P9 (Markdown only): a line in a code fence, or a run of plain spaces that ends at a
    table pipe aligned with the delimiter row.
    """
    if sid == "EA3":
        return _license_name(rel) and _license_boilerplate(text.lines, index)
    if sid == "P9" and _ext(rel) in SCANNER_MARKDOWN_EXT:
        if text.fenced(index):
            return True
        line = match.string
        start, end = match.start(), match.end()
        while start > 0 and _is_padding(line[start - 1]):
            start -= 1
        while end < len(line) and _is_padding(line[end]):
            end += 1
        return end in text.table_bounds().get(index, ()) and line[start:end] == " " * (end - start)
    if sid == "P6" and _ext(rel) in SCANNER_IDENTIFIER_EXT:
        found = match.group(0)
        # target_is_identifier_prefix: an unqualified target noun that runs on into an identifier
        after = match.string[match.end():match.end() + 1]
        if (_P6_TARGET_END.search(found) and not _P6_QUALIFIED_TARGET.search(found)
                and after and (after.isalnum() or after in "_$")):
            return True
        if _ext(rel) in PYTHON_EXT and _P6_LOCAL_RETURN.fullmatch(found):
            # returns_local_value: a real return statement of a name its own function binds.
            # Comments, strings and a file that does not parse are not exempt.
            return (index + 1, match.start()) in text.python_local_returns()
    return False


_PY_SCOPES = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda, ast.ListComp, ast.SetComp,
              ast.DictComp, ast.GeneratorExp)
MAX_PY_PARSE_CHARS = 1_000_000
PY_SCANNER_VERSION = (3, 13)  # the Python the scanner venv runs


def _python_local_returns(source: str) -> set[tuple[int, int]]:
    """(line, column) of each ``return <name>`` whose name the enclosing function binds
    (a parameter or a Name store in its body, nested scopes excluded, minus names it
    declares global or nonlocal; imports and nested def/class names do not count). Empty when the
    source does not parse or is too large to parse."""
    if len(source) > MAX_PY_PARSE_CHARS:
        return set()
    try:
        # The scanner venv parses with Python 3.13: newer syntax (t-strings, `except A, B:`)
        # fails there and is reported, so it is not exempt here either.
        tree = ast.parse(source, feature_version=PY_SCANNER_VERSION)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return set()
    out: set[tuple[int, int]] = set()
    for func in ast.walk(tree):
        if not isinstance(func, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        args = func.args
        bound = {a.arg for a in [*args.posonlyargs, *args.args, *args.kwonlyargs] if a}
        bound |= {a.arg for a in (args.vararg, args.kwarg) if a}
        declared: set[str] = set()
        returns = []
        stack = list(func.body)
        while stack:
            node = stack.pop()
            if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
                bound.add(node.id)
            elif isinstance(node, (ast.Global, ast.Nonlocal)):
                declared.update(node.names)
            elif isinstance(node, ast.Return) and isinstance(node.value, ast.Name):
                returns.append(node)
            if isinstance(node, _PY_SCOPES):
                continue
            stack.extend(ast.iter_child_nodes(node))
        bound -= declared
        out |= {(r.lineno, r.col_offset) for r in returns if r.value.id in bound}
    return out


class _FileText:
    """A file's lines and, built on first use, its whole text with the line start offsets."""

    def __init__(self, lines: list[str], lone_cr: bool = False) -> None:
        self.lines = lines
        self.lone_cr = lone_cr  # the file had a CR not followed by LF
        self._content: str | None = None
        self._starts: list[int] = []
        self._fences: list[bool] | None = None
        self._tables: dict[int, set[int]] | None = None
        self._local_returns: set[tuple[int, int]] | None = None

    def fenced(self, index: int) -> bool:
        """Whether line ``index`` is a Markdown fence line or inside a fence."""
        if self._fences is None:
            inside, self._fences = False, []
            for line in self.lines:
                if _FENCE.match(line):
                    self._fences.append(True)
                    inside = not inside
                else:
                    self._fences.append(inside)
        return self._fences[index]

    def python_local_returns(self) -> set[tuple[int, int]]:
        if self._local_returns is None:
            self._local_returns = _python_local_returns(self.content)
        return self._local_returns

    def table_bounds(self) -> dict[int, set[int]]:
        if self._tables is None:
            self._tables = _table_boundaries(self.lines)
        return self._tables

    @property
    def content(self) -> str:
        if self._content is None:
            self._content = "\n".join(self.lines)
            pos = 0
            for line in self.lines:
                self._starts.append(pos)
                pos += len(line) + 1
        return self._content

    def offset(self, index: int) -> int:
        _ = self.content
        return self._starts[index]
