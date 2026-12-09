# SPDX-License-Identifier: AGPL-3.0-only
"""Git commit-msg hook: enforce the commit message standard of the author's repositories.

Standard (version 1.0.0, 2026-12-08):
- Conventional Commits 1.0.0 header: 'type(scope)!: description', scope and
  '!' optional;
- type in the commitlint config-conventional list, lower case: build, chore,
  ci, docs, feat, fix, perf, refactor, revert, style, test;
- description in lower case (an acronym may open it), imperative mood, no
  final period;
- header at most 72 characters, US-ASCII; body after a blank line, lines of
  at most 72 columns (indented lines, URLs and single tokens are exempt);
- internal tracking ids (round, audit, UX, backlog, decision codes) never in
  the header; in the body each one needs a description on the same line;
- no trace of AI tools and no co-author trailer;
- messages written by git itself ('Merge ', 'Revert "', 'fixup! ',
  'squash! ', 'amend! ') skip the header format and length checks.

Extra internal id prefixes for one repository (matched with or without the
dash, e.g. P16 and P-16):
    git config hooks.internalIds "p,v"

Called by the commit-msg wrapper. Enable once per clone:
    git config core.hooksPath tools/hooks
Canonical copy: the git-hooks folder of the author's workspace; copy it unchanged.
"""

import codecs
import io
import re
import subprocess
import sys

VERSION = "1.0.0"
MAX_HEADER = 72
MAX_BODY_LINE = 72
TYPES = ("build", "chore", "ci", "docs", "feat", "fix", "perf", "refactor", "revert", "style", "test")
HEADER_RE = re.compile(r"^(?P<type>[A-Za-z]+)(?:\((?P<scope>[^()]*)\))?(?P<bang>!)?: (?P<desc>.*)$")
SCOPE_RE = re.compile(r"^[a-z0-9][a-z0-9._/-]*(?:,[a-z0-9][a-z0-9._/-]*)*$")
AUTOMATIC_RE = re.compile(r'^(Merge |Revert "|fixup! |squash! |amend! )')
DEFAULT_ID_PREFIXES = ("rodada", "round", "aud", "ux", "f", "c", "am", "d")
NOT_IMPERATIVE = frozenset((
    "added", "adds", "fixed", "fixes", "updated", "updates", "removed", "removes", "changed", "changes",
    "improved", "improves", "implemented", "implements", "created", "creates", "moved", "moves",
    "renamed", "renames", "deleted", "deletes", "refactored", "refactors", "adding", "fixing", "updating"))
# Kept in rot13 so repository guards that grep tracked files for these words
# do not match this file.
AI_RE = re.compile(codecs.decode(
    r"pb-nhguberq-ol|pynhqr|naguebcvp|trarengrq (jvgu|ol)|trzvav|bcranv|pungtcg|pbcvybg", "rot13")
    + "|" + chr(0x1F916), re.IGNORECASE)
WORD_RE = re.compile(r"[A-Za-z][A-Za-z'/-]+")
EXAMPLE = ("fix(packaging): build the CO-RE object only when the kernel has BTF\n"
           "\n"
           "Leap 15.3 and older have no BTF; the agent requires python3-bcc\n"
           "there.\n"
           "\n"
           "Refs: F-081 (agent packages outside SUSE)")


def id_regex(extra_prefixes=()):
    """Return the regex that finds internal tracking ids.

    Default prefixes need the dash (AUD-121, F-081, UX-043, ranges like
    AUD-200..205); 'rodada'/'round' followed by a number or a single letter
    also count. Extra prefixes match with or without the dash (P16, P-16).
    """
    default = "|".join(DEFAULT_ID_PREFIXES)
    parts = [r"\b(?:%s)-\d+(?:\.\.\d+)?\b" % default,
             r"\b(?:rodada|round)[-_ ]?(?:\d+|[A-Za-z])\b"]
    extra = [re.escape(p.strip().lower()) for p in extra_prefixes if p.strip()]
    if extra:
        parts.append(r"\b(?:%s)-?\d+(?:\.\.\d+)?\b" % "|".join(extra))
    return re.compile("|".join(parts), re.IGNORECASE)


def strip_comments(text):
    """Drop the lines git treats as comments, the scissors section and trailing blank lines."""
    lines = []
    for raw in text.split("\n"):
        line = raw.rstrip("\r")
        if line.startswith("# ------------------------ >8 ------------------------"):
            break
        if not line.startswith("#"):
            lines.append(line)
    while lines and not lines[-1].strip():
        lines.pop()
    return lines


def check_description(desc, errors):
    """Append the violations of the header description."""
    if not desc.strip():
        errors.append("the description after ': ' is empty")
        return
    first = desc.split()[0]
    acronym = len(first) > 1 and first.upper() == first and any(c.isalpha() for c in first)
    if desc[0].isupper() and not acronym:
        errors.append("the description starts with a capital letter; write it in lower case "
                      "(an acronym such as BTF may open it)")
    if desc.rstrip().endswith("."):
        errors.append("the description ends with a period; remove it")
    if first.lower().strip(",:;") in NOT_IMPERATIVE:
        errors.append("the description starts with '%s'; use the imperative mood ('add', 'fix', "
                      "'update')" % first)


def check_header(header, ids, errors):
    """Append the violations of the first line."""
    match = HEADER_RE.match(header)
    if not match:
        errors.append("the first line must be 'type(scope): description' with type in %s"
                      % ", ".join(TYPES))
        return
    ctype = match.group("type")
    if ctype not in TYPES:
        if ctype.lower() in TYPES:
            errors.append("type '%s' must be lower case: '%s'" % (ctype, ctype.lower()))
        else:
            errors.append("type '%s' is not one of %s" % (ctype, ", ".join(TYPES)))
    scope = match.group("scope")
    if scope is not None and not SCOPE_RE.match(scope):
        errors.append("scope '%s' must be lower case module or component names, separated by commas"
                      % scope)
    check_description(match.group("desc"), errors)


def check_body(lines, ids, errors):
    """Append the violations of the body lines (lines[2:] of the message)."""
    for number, line in enumerate(lines, 3):
        exempt = (not line.strip() or line[:1] in (" ", "\t") or "://" in line or " " not in line.strip())
        if len(line) > MAX_BODY_LINE and not exempt:
            errors.append("body line %d has %d columns; wrap at %d" % (number, len(line), MAX_BODY_LINE))
        found = ids.findall(line)
        if found:
            rest = ids.sub(" ", line)
            rest = re.sub(r"^\s*[A-Za-z-]+:\s", " ", rest)
            words = [w for w in WORD_RE.findall(rest) if len(w) > 1]
            if len(words) < 3:
                errors.append("body line %d cites %s without saying what it is; describe it on the same "
                              "line, e.g. 'F-081 (agent packages outside SUSE)'" % (number, ", ".join(found)))


def check(text, extra_prefixes=()):
    """Return the list of rule violations of a commit message (empty if valid)."""
    lines = strip_comments(text)
    if not lines or not lines[0].strip():
        return ["empty commit message"]
    header = lines[0]
    errors = []
    ids = id_regex(extra_prefixes)
    if not AUTOMATIC_RE.match(header):
        if len(header) > MAX_HEADER:
            errors.append("the first line has %d characters; the limit is %d" % (len(header), MAX_HEADER))
        if any(ord(c) > 127 for c in header):
            errors.append("the first line must be US-ASCII (no accents or special characters)")
        check_header(header, ids, errors)
        found = ids.findall(header)
        if found:
            errors.append("internal tracking id in the first line (%s); name the module in the scope "
                          "and cite the id in the body, with its description" % ", ".join(found))
    if len(lines) > 1 and lines[1].strip():
        errors.append("the second line must be blank when there is a body")
    check_body(lines[2:], ids, errors)
    if AI_RE.search("\n".join(lines)):
        errors.append("the message mentions an AI tool or carries a co-author trailer")
    return errors


def repo_prefixes():
    """Return the extra internal id prefixes set with 'git config hooks.internalIds'."""
    try:
        out = subprocess.check_output(["git", "config", "--get", "hooks.internalIds"],
                                      stderr=subprocess.DEVNULL, universal_newlines=True)
    except (OSError, subprocess.CalledProcessError):
        return ()
    return tuple(p for p in re.split(r"[,\s]+", out) if p)


def main(argv):
    """Read the message file given by git and refuse the commit on any violation."""
    if len(argv) > 1 and argv[1] in ("--version", "-V"):
        sys.stdout.write("commit-msg %s\n" % VERSION)
        return 0
    if len(argv) < 2 or argv[1] in ("--help", "-h"):
        sys.stdout.write(__doc__)
        return 0 if len(argv) > 1 else 2
    with io.open(argv[1], encoding="utf-8", errors="replace") as handle:
        errors = check(handle.read(), repo_prefixes())
    if not errors:
        return 0
    sys.stderr.write("commit refused:\n")
    for err in errors:
        sys.stderr.write("  - %s\n" % err)
    sys.stderr.write("\nvalid example:\n\n%s\n" % EXAMPLE)
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
