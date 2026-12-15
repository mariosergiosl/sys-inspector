"""Git pre-commit and pre-push guard: keep client data out of the author's repositories.

The patterns live outside every repository (they are client data themselves), in a text file read at each
run. Each non-empty line that does not start with '#' is:

    <kind> <name> <regex>

- kind 'deny': searched in text files, commit messages and tag messages;
- kind 'deny-all': also searched inside binary files (for example a host name in an RPM header);
- kind 'allow': text matched by it is removed before the deny patterns run (fictitious examples);
- kind 'file': a path pattern (fnmatch, case ignored) of files that never enter a repository, such as packages
  built in the client environment, disk images and captures.

The patterns file is taken from 'git config hooks.clientPatterns', else from the environment variable
CLIENT_DATA_PATTERNS, else from the first of DEFAULT_PATTERNS that exists (the workstation, then the shared folder
seen inside the lab VMs). A missing file stops the commit or the push: the guard fails closed. One repository may
accept more, never less, in two ways:

    git config --add hooks.clientAllow "<regex>"        text accepted in this clone only
    git config --add hooks.clientAllowFiles "<glob>"    files accepted in this clone only

or, versioned and valid also in CI, the file ALLOW_FILE of the repository, with lines 'allow <name> <regex>' and
'allow-file <name> <glob>' only (fictitious examples; keep each regex as narrow as the example it accepts).

Modes:
    client_data_guard.py pre-commit                  staged files (called by the pre-commit wrapper)
    client_data_guard.py pre-push <remote> <url>     commits, files and tags about to be sent (pre-push wrapper)
    client_data_guard.py tree [<repository>]         the tracked files of a working tree (used by the tests)
    client_data_guard.py scan <repository>           every object of a repository, for audits (read only)

Found values are printed masked, so the report itself does not repeat the client data.
Canonical copy: the git-hooks folder of the author's workspace; copy it unchanged.
"""

import fnmatch
import os
import re
import subprocess
import sys

VERSION = "1.1.0"
DEFAULT_PATTERNS = (r"C:\Syncfolder\Trabalho\0-Cofre\padroes-dados-cliente.txt",
                    "/opt/host/Syncfolder/Trabalho/0-Cofre/padroes-dados-cliente.txt")
ALLOW_FILE = "tools/hooks/client-data-allow.txt"
ZERO = "0" * 40
KINDS = ("deny", "deny-all", "allow", "file")
PIPES = {"stdout": subprocess.PIPE, "stderr": subprocess.PIPE}


class Patterns:
    """Compiled patterns of one run."""

    def __init__(self, deny, deny_all, allow, files, files_allowed):
        """Keep the compiled lists: deny, deny_all and allow hold (name, regex), files (name, glob)."""
        self.deny = deny
        self.deny_all = deny_all
        self.allow = allow
        self.files = files
        self.files_allowed = files_allowed


def parse_patterns(text, extra_allow=(), extra_files=()):
    """Return Patterns from the text of a patterns file plus the repository additions."""
    deny, deny_all, allow, files = [], [], [], []
    for number, line in enumerate(text.splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 2)
        if len(parts) < 3 or parts[0] not in KINDS:
            raise ValueError("line %d: expected '<kind> <name> <regex>' with kind in %s" % (number, ", ".join(KINDS)))
        kind, name, value = parts
        try:
            if kind == "file":
                files.append((name, value))
            else:
                regex = re.compile(value.encode("utf-8"), re.IGNORECASE)
                {"deny": deny, "deny-all": deny_all, "allow": allow}[kind].append((name, regex))
        except re.error as exc:
            raise ValueError("line %d: invalid regex: %s" % (number, exc)) from exc
    for value in extra_allow:
        allow.append(("repository", re.compile(value.encode("utf-8"), re.IGNORECASE)))
    return Patterns(deny, deny_all, allow, files, list(extra_files))


def is_binary(data):
    """Return True for content that git would treat as binary (a NUL byte in the first 8000 bytes)."""
    return b"\0" in data[:8000]


def mask(value):
    """Return the value with only its first three characters visible."""
    text = value.decode("utf-8", "replace")
    return text[:3] + "*" * max(len(text) - 3, 3)


def find_in_content(data, patterns):
    """Return [(pattern name, masked value)] found in one content."""
    binary = is_binary(data)
    cleaned = data
    for _name, regex in patterns.allow:
        cleaned = regex.sub(b" ", cleaned)
    found = []
    for name, regex in patterns.deny_all + ([] if binary else patterns.deny):
        for match in regex.finditer(cleaned):
            found.append((name, mask(match.group(0))))
    return found


def forbidden_file(path, patterns):
    """Return the name of the 'file' pattern that forbids this path, or None."""
    normalized = path.replace("\\", "/").lower()
    if any(fnmatch.fnmatch(normalized, glob.lower()) for glob in patterns.files_allowed):
        return None
    for name, glob in patterns.files:
        if fnmatch.fnmatch(normalized, glob.lower()):
            return name
    return None


def git(repo, *args, data=None):
    """Run git in repo and return stdout bytes; raise on failure."""
    result = subprocess.run(["git", "-C", repo] + list(args), input=data, check=False, **PIPES)
    if result.returncode != 0:
        raise RuntimeError("git %s: %s" % (" ".join(args), result.stderr.decode("utf-8", "replace").strip()))
    return result.stdout


def git_config_all(repo, key):
    """Return every value of a multi-valued git config key (empty list when unset)."""
    result = subprocess.run(["git", "-C", repo, "config", "--get-all", key], check=False, **PIPES)
    return [line for line in result.stdout.decode("utf-8", "replace").splitlines() if line]


def repo_root(repo):
    """Return the top folder of the working tree, or repo itself for a bare repository."""
    result = subprocess.run(["git", "-C", repo, "rev-parse", "--show-toplevel"], check=False, **PIPES)
    return result.stdout.decode("utf-8", "replace").strip() if result.returncode == 0 else repo


def parse_allow_file(text):
    """Return (regexes, globs) from the versioned allow file; any other kind of line is refused."""
    regexes, globs = [], []
    for number, line in enumerate(text.splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 2)
        if len(parts) < 3 or parts[0] not in ("allow", "allow-file"):
            raise ValueError("%s line %d: only 'allow <name> <regex>' and 'allow-file <name> <glob>' are accepted"
                             % (ALLOW_FILE, number))
        (regexes if parts[0] == "allow" else globs).append(parts[2])
    return regexes, globs


def patterns_path(repo):
    """Return the patterns file chosen for a repository (it may not exist)."""
    path = (git_config_all(repo, "hooks.clientPatterns") or [os.environ.get("CLIENT_DATA_PATTERNS", "")])[-1]
    if path:
        return path
    return next((p for p in DEFAULT_PATTERNS if os.path.isfile(p)), DEFAULT_PATTERNS[0])


def load_patterns(repo):
    """Return Patterns for a repository, or raise SystemExit with the reason (fail closed)."""
    path = patterns_path(repo)
    if not os.path.isfile(path):
        raise SystemExit("client-data guard: patterns file not found: %s\nNothing was committed or sent. "
                         "Point 'git config hooks.clientPatterns' or CLIENT_DATA_PATTERNS to the file." % path)
    with open(path, encoding="utf-8") as handle:
        text = handle.read()
    allow = git_config_all(repo, "hooks.clientAllow")
    files = git_config_all(repo, "hooks.clientAllowFiles")
    allow_file = os.path.join(repo_root(repo), ALLOW_FILE)
    try:
        if os.path.isfile(allow_file):
            with open(allow_file, encoding="utf-8") as handle:
                regexes, globs = parse_allow_file(handle.read())
            allow, files = allow + regexes, files + globs
        return parse_patterns(text, allow, files)
    except ValueError as exc:
        raise SystemExit("client-data guard: %s: %s" % (path, exc)) from exc


def check_content(data, path, patterns, findings, where):
    """Check one file content and its path, and append the findings."""
    name = forbidden_file(path, patterns)
    if name:
        findings.append((where, path, name, "file not allowed"))
    for pattern, value in find_in_content(path.encode("utf-8"), patterns):
        findings.append((where, path, pattern, value + " (in the path)"))
    for pattern, value in find_in_content(data, patterns):
        findings.append((where, path, pattern, value))


def check_blob(repo, blob, path, patterns, findings, where):
    """Check one blob (content and path) and append the findings."""
    check_content(git(repo, "cat-file", "blob", blob), path, patterns, findings, where)


def read_objects(repo, shas):
    """Yield (sha, type, content) for each object, through one 'git cat-file --batch' process."""
    process = subprocess.Popen(["git", "-C", repo, "cat-file", "--batch"], stdin=subprocess.PIPE,
                               stdout=subprocess.PIPE)
    try:
        for sha in shas:
            process.stdin.write(sha.encode() + b"\n")
            process.stdin.flush()
            header = process.stdout.readline().split()
            if len(header) < 3:
                continue
            size = int(header[2])
            content = process.stdout.read(size)
            process.stdout.read(1)
            yield sha, header[1].decode(), content
    finally:
        process.stdin.close()
        process.wait()


def staged(repo, patterns):
    """Return the findings in the staged files."""
    findings = []
    out = git(repo, "diff", "--cached", "--name-only", "-z", "--diff-filter=ACMR", "--no-renames")
    for path in [p.decode("utf-8") for p in out.split(b"\0") if p]:
        blob = git(repo, "rev-parse", ":" + path).decode().strip()
        check_blob(repo, blob, path, patterns, findings, "staged")
    return findings


def commit_message(repo, commit):
    """Return the raw message of a commit or tag object."""
    raw = git(repo, "cat-file", "-p", commit)
    return raw.split(b"\n\n", 1)[1] if b"\n\n" in raw else b""


def changed_blobs(repo, commit):
    """Return [(blob, path)] added or modified by a commit (all parents for a merge)."""
    out = git(repo, "diff-tree", "-r", "--root", "-m", "--no-commit-id", "--no-renames", "-z", commit)
    fields = out.split(b"\0")
    result = []
    index = 0
    while index + 1 < len(fields):
        meta, path = fields[index], fields[index + 1]
        index += 2
        parts = meta.split()
        if len(parts) >= 5 and parts[4] != b"D" and parts[1] != b"160000":
            result.append((parts[3].decode(), path.decode("utf-8")))
    return result


def outgoing(repo, remote, lines, patterns):
    """Return the findings in what a push would send; lines are the pre-push input lines."""
    findings, seen = [], set()
    for line in lines:
        parts = line.split()
        if len(parts) != 4 or parts[1] == ZERO:
            continue
        local_ref, local_sha, remote_ref, remote_sha = parts
        where = "%s -> %s" % (local_ref, remote_ref)
        if git(repo, "cat-file", "-t", local_sha).strip() == b"tag":
            for pattern, value in find_in_content(commit_message(repo, local_sha), patterns):
                findings.append((where, "tag message", pattern, value))
        exclude = ["--not", "--remotes=" + remote] if remote else []
        if remote_sha != ZERO and subprocess.run(["git", "-C", repo, "cat-file", "-e", remote_sha],
                                                 check=False, **PIPES).returncode == 0:
            exclude += [remote_sha] if exclude else ["--not", remote_sha]
        commits = git(repo, "rev-list", local_sha, *exclude).decode().split()
        for commit in commits:
            if commit in seen:
                continue
            seen.add(commit)
            for pattern, value in find_in_content(commit_message(repo, commit), patterns):
                findings.append((where, "message of " + commit[:8], pattern, value))
            for blob, path in changed_blobs(repo, commit):
                if (blob, path) in seen:
                    continue
                seen.add((blob, path))
                check_blob(repo, blob, path, patterns, findings, where + " " + commit[:8])
    return findings


def tracked_tree(repo, patterns):
    """Return the findings in the tracked files of a working tree, read from disk (uncommitted edits count)."""
    findings = []
    root = repo_root(repo)
    out = git(root, "ls-files", "-z")
    for path in [p.decode("utf-8") for p in out.split(b"\0") if p]:
        full = os.path.join(root, path)
        if not os.path.isfile(full):
            continue
        with open(full, "rb") as handle:
            check_content(handle.read(), path, patterns, findings, "tree")
    return findings


def scan_repository(repo, patterns):
    """Return the findings in every object reachable from every ref of a repository (refs/pull included)."""
    findings, paths = [], {}
    out = git(repo, "rev-list", "--objects", "--all").decode("utf-8", "replace")
    for line in out.splitlines():
        sha, _space, path = line.partition(" ")
        paths.setdefault(sha, path)
    for sha, kind, content in read_objects(repo, list(paths)):
        if kind == "blob":
            check_content(content, paths[sha], patterns, findings, "object")
        elif kind in ("commit", "tag"):
            message = content.split(b"\n\n", 1)[1] if b"\n\n" in content else b""
            for pattern, value in find_in_content(message, patterns):
                findings.append(("object", "message of " + sha[:8], pattern, value))
    return findings


def report(findings, title):
    """Print the findings and return the exit code (1 when there is any)."""
    if not findings:
        return 0
    print("client-data guard: %s refused, %d finding(s):" % (title, len(findings)), file=sys.stderr)
    for where, path, pattern, value in findings[:200]:
        print("  [%s] %s: %s %s" % (where, path, pattern, value), file=sys.stderr)
    if len(findings) > 200:
        print("  ... and %d more" % (len(findings) - 200), file=sys.stderr)
    print("Replace the client data with fictitious values (RFC 5737 addresses, f1111111, patrimonio with day 999),\n"
          "or move the file to internal/. A fictitious example can be allowed in this repository with\n"
          "git config --add hooks.clientAllow \"<regex>\".", file=sys.stderr)
    return 1


def main(argv=None):
    """Run the chosen mode and return the exit code."""
    argv = sys.argv[1:] if argv is None else argv
    if argv[:1] in (["--version"], ["-V"]):
        print("client_data_guard.py " + VERSION)
        return 0
    if not argv or argv[0] in ("-h", "--help") or argv[0] not in ("pre-commit", "pre-push", "tree", "scan"):
        print(__doc__)
        return 0 if argv[:1] in (["-h"], ["--help"]) else 2
    mode = argv[0]
    repo = argv[1] if mode in ("tree", "scan") and len(argv) > 1 else "."
    try:
        patterns = load_patterns(repo)
        if mode == "pre-commit":
            return report(staged(repo, patterns), "commit")
        if mode == "pre-push":
            remote = argv[1] if len(argv) > 1 else ""
            return report(outgoing(repo, remote, sys.stdin.read().splitlines(), patterns), "push")
        findings = (tracked_tree if mode == "tree" else scan_repository)(repo, patterns)
        for where, path, pattern, value in findings:
            print("%s\t%s\t%s\t%s" % (where, path, pattern, value))
        print("findings=%d" % len(findings))
        return 1 if findings else 0
    except SystemExit as exc:
        print(exc, file=sys.stderr)
        return 1
    except RuntimeError as exc:
        print("client-data guard: %s" % exc, file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
