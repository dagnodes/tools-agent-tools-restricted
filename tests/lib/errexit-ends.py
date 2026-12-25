#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""tests/lib/errexit-ends.py <file>... : report the two shapes that end a test file ahead of its result line.

A test file runs under `set -e` and prints its counts in `finish`, so a command that ends it early leaves neither
a failure nor a count behind. The two shapes read as harmless (ref-section-c3u9 states the shell's side):

  chain    a function whose last command is an `&&` chain, called as a command of its own or captured by
           an assignment: a false chain is the function's status, the assignment takes it, and it ends the file.
           The finding names the chain's line and the first such call.
  anchor   an assignment that captures a pipeline opening with a numbered `grep`: the anchor that does not match ends
           the file ahead of the `[[ -z ... ]]` that would name it.

`tests/unit/errexit-ends.sh` runs this over the test sources and holds the fixture that proves each shape on known
input. The quoting and nesting are read by `pipefail-readers.py`, imported from beside this file.

Prints one line per finding, `<file>:<line>: <shape>: <what>`, and exits 1 when it printed any, else 0. A file whose
quoting the scanner does not follow to its end is itself a finding (`unparsed`). An error of the scanner's own exits 2.

What is read: each file that sets errexit, sources the harness, which sets it, or sits in `lib/`, whose files are
sourced under it. A function is known in its own file and in each file whose `source` line names that file.

What counts as guarded, and is not reported: a command under `if`, `elif`, `while`, `until` or `!`, one with a `&&`
or `||` after it, one in the background, one inside a command or process substitution, and one after `set +e`, each
for a command inside a group or a compound that is guarded as well. A chain ending in `|| ...` takes the status of
that last command and is not reported. A function every call of which is guarded runs without errexit, so what
its body holds is not reported.

What it does not follow, so a clean report is not a proof: a status the command after a bare call reads (`f; rc=$?`),
a function called by a name held in a variable, through a trap or from a `bash -c` body, a `source` of a name held in
a variable, and control flow. `set +e` is read by position in the file.
"""
import importlib.util
import os
import re
import sys

sys.dont_write_bytecode = True
_spec = importlib.util.spec_from_file_location(
    "pipefail_readers", os.path.join(os.path.dirname(os.path.abspath(__file__)), "pipefail-readers.py"))
pipefail_readers = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(pipefail_readers)

ASSIGNMENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(?:\[[^\]]*\])?\+?=")
FUNCTION = re.compile(r"(?:function[ \t]+)?([A-Za-z_][A-Za-z0-9_:.-]*)[ \t]*\([ \t]*\)[ \t\n]*")
SETS_ERREXIT = re.compile(r"set[ \t]+(?:-[a-z]*e[a-z]*|-o[ \t]+errexit)(?![a-z])")
CLEARS_ERREXIT = re.compile(r"set[ \t]+(?:\+[a-z]*e[a-z]*|\+o[ \t]+errexit)(?![a-z])")
SOURCED = re.compile(r"^[ \t]*(?:source|\.)[ \t].*?([A-Za-z0-9_.-]+\.sh)", re.M)
NUMBERED = re.compile(r"-[A-Za-z]*n|--line-number$")
CAPTURED = "captured"
CLOSERS = {"fi": "if", "done": "loop", "esac": "case", "}": "group"}


class Commands:
    """The commands of one span at one nesting level: what each list ends on, and the commands errexit applies to."""

    def __init__(self, source, start, end, level):
        self.source = source
        self.calls = []         # (name, offset, function, guarded): each command word, and the function it sits in;
                                # guarded is CAPTURED for a call whose status an unguarded assignment takes
        self.anchors = []       # (offset, function): each unguarded assignment that captures a numbered grep
        self.functions = {}     # name -> offset of the chain its body ends on, or None
        self.last = None        # the last list: {"chain": offset or None, "pipeline": the words of its last pipeline}
        self._read(start, end, level)

    def _read(self, start, end, level):
        mask, depth = self.source.mask, self.source.depth
        blocks = [new_block("span", None)]
        words, i = [], start

        def end_command():
            if words and not blocks[-1]["closed"]:      # the words after a compound are its redirections
                blocks[-1]["stages"].append({"words": words[:], "compound": None})
            words.clear()
            blocks[-1]["closed"] = False

        def end_pipeline(operator):
            end_command()
            block = blocks[-1]
            if block["stages"]:
                block["pipelines"].append({"stages": block["stages"], "negated": block["negated"], "then": operator})
            block["stages"], block["negated"] = [], False

        def end_list(background=False):
            end_pipeline(None)
            block = blocks[-1]
            if block["pipelines"]:
                self._close_list(block, background)
            block["pipelines"] = []

        def open_block(kind, name=None):
            blocks.append(new_block(kind, name))

        def close_block():
            end_list()
            block = blocks.pop()
            if block["kind"] == "function":
                self.functions[block["name"]] = block["last"]["chain"] if block["last"] else None
                self._keep(block, block["name"])
                return
            blocks[-1]["stages"].append({"words": [], "compound": block})
            blocks[-1]["closed"] = True

        while i < end:
            c = mask[i]
            if i in self.source.heredocs:
                i = self.source.heredocs[i]
                continue
            if depth[i] == level and not words:
                m = FUNCTION.match(mask, i)
                if m and mask[m.end():m.end() + 1] == "{":
                    open_block("function", m.group(1))
                    i = m.end() + 1
                    continue
            if depth[i] == level and c in " \t":
                i += 1
                continue
            if c == pipefail_readers.MASKED and self.source.text[i] == "#":
                while i < end and mask[i] != "\n":      # a comment; a quoted `#` opens on its quote
                    i += 1
                continue
            if depth[i] == level and c in "\n;&|":
                two = mask[i:i + 2]
                if two in ("&&", "||"):
                    end_pipeline(two)
                    i += 2
                elif two == ";;" or two == ";&":
                    end_list()
                    blocks[-1]["pattern"] = blocks[-1]["kind"] == "case"
                    i += 2
                elif c == "|":
                    end_command()
                    i += 1 + (two == "|&")
                elif c == ";" and self.source.text[i] == ")":
                    words.clear()               # the words before it are a case arm's pattern
                    blocks[-1]["pattern"] = False
                    i += 1
                elif c == "\n" and not words and not blocks[-1]["stages"]:
                    i += 1                      # a blank line, or the line feed after `&&`, `||` or `|`
                elif c == "\n" and blocks[-1]["pattern"]:
                    i += 1
                else:
                    end_list(background=c == "&")
                    i += 1
                continue
            if depth[i] == level and c == "(" and not words:
                close = self.source.closing(i, end)
                inner = Commands(self.source, i + 1, close, level + 1)
                self.functions.update(inner.functions)
                group = new_block("group", None)
                group.update(last=inner.last, anchors=[at for at, _ in inner.anchors],
                             calls=[(name, at, guarded) for name, at, _, guarded in inner.calls])
                blocks[-1]["stages"].append({"words": [], "compound": group})
                blocks[-1]["closed"] = True
                i = close + 1
                continue
            word_start = i
            while i < end and not (depth[i] == level and mask[i] in " \t\n;&|"):
                if mask[i] == "&" or (mask[i] in "<>" and mask[i + 1:i + 2] == "&"):
                    i += 1                      # a descriptor's `>&2`
                i += 1
                if i < end and mask[i] == "&" and mask[i - 1] in "<>":
                    i += 1
            word = mask[word_start:i]
            if not words and not blocks[-1]["pattern"]:
                if word == "!":
                    blocks[-1]["negated"] = True
                    continue
                if word in ("time", "function"):
                    continue
                if word in ("if", "while", "until", "for", "select"):
                    open_block("if" if word == "if" else "loop")
                    blocks[-1]["condition"] = True
                    continue
                if word in ("then", "do"):
                    end_list()
                    blocks[-1]["condition"] = False
                    continue
                if word in ("else", "elif"):
                    end_list()
                    blocks[-1]["condition"] = word == "elif"
                    continue
                if word == "case":
                    open_block("case")
                    blocks[-1]["pattern"] = True
                    continue
                if word == "{":
                    open_block("group")
                    continue
            if word in CLOSERS and (not words or blocks[-1]["pattern"]) and len(blocks) > 1:
                words.clear()
                blocks[-1]["pattern"] = False
                close_block()
                continue
            words.append((word_start, i))
        while len(blocks) > 1:
            close_block()
        end_list()
        self.last = blocks[0]["last"]
        self._keep(blocks[0], None)

    def _close_list(self, block, background):
        """Read one list: record what errexit applies to in it, and what the block ends on."""
        pipelines = block["pipelines"]
        for pipeline in pipelines:
            guarded = background or block["condition"] or pipeline["negated"] or pipeline["then"] is not None
            for stage in pipeline["stages"]:
                if stage["compound"] is not None:
                    inner = stage["compound"]
                    block["calls"] += [(name, at, True if guarded else inside) for name, at, inside in inner["calls"]]
                    block["anchors"] += [] if guarded else inner["anchors"]
                else:
                    unread = guarded or self.source.is_errexit_off(stage["words"][0][0])
                    self._read_command(block, stage["words"], unread)
        if block["condition"]:
            return
        final = pipelines[-1]
        chain = None
        if len(pipelines) > 1 and pipelines[-2]["then"] == "&&":
            chain = first_offset(pipelines[0])
        elif len(final["stages"]) == 1 and final["stages"][0]["compound"] is not None:
            last = final["stages"][0]["compound"]["last"]
            chain = last["chain"] if last else None
        block["last"] = {"chain": chain, "pipeline": final}

    def _read_command(self, block, words, guarded):
        """Record the command `words` calls, or the numbered search an assignment captures."""
        spans = [span for span in words if not ASSIGNMENT.match(self.source.mask, *span)]
        if spans:
            start, end = spans[0]
            block["calls"].append((self.source.mask[start:end], start, guarded))
            return
        captured = self.source.last_substitution(words)
        if captured is None:
            return
        inner = Commands(self.source, *captured)
        stages = inner.last["pipeline"]["stages"] if inner.last and not guarded else []
        statuses = {stage["words"][0][0] for stage in stages if stage["words"]}
        block["calls"] += [(name, at, CAPTURED if at in statuses else True) for name, at, _, _ in inner.calls]
        if not guarded and inner.last and is_numbered_search(self.source, inner.last["pipeline"]):
            block["anchors"].append(words[0][0])

    def _keep(self, block, function):
        self.calls += [(name, at, function, guarded) for name, at, guarded in block["calls"]]
        self.anchors += [(at, function) for at in block["anchors"]]


def new_block(kind, name):
    """Return the state of one group, compound or function body."""
    return {"kind": kind, "name": name, "condition": False, "pattern": False, "negated": False, "closed": False,
            "stages": [], "pipelines": [], "last": None, "calls": [], "anchors": []}


def first_offset(pipeline):
    """Return the offset a pipeline starts at; a compound has no word of its own, so its last chain's stands in."""
    for stage in pipeline["stages"]:
        if stage["words"]:
            return stage["words"][0][0]
        last = stage["compound"]["last"]
        if last:
            return last["chain"] if last["chain"] is not None else first_offset(last["pipeline"])
    return 0


def is_numbered_search(source, pipeline):
    """Succeed when the pipeline opens with `grep` and an option that prints line numbers."""
    words = [source.text[start:end] for start, end in pipeline["stages"][0]["words"]]
    while words and (words[0] in ("command", "builtin") or ASSIGNMENT.match(words[0])):
        words.pop(0)
    if not words or words[0].rsplit("/", 1)[-1] not in pipefail_readers.GREP_NAMES:
        return False
    options = []
    for word in words[1:]:
        if word == "--":
            break
        options.append(word)
    return any(NUMBERED.match(word) for word in options)


class Source:
    """One shell file: its text, the scanner's mask over it, and the commands read from that."""

    def __init__(self, path):
        with open(path, encoding="utf-8", errors="replace") as handle:
            self.text = handle.read()
        spans = []
        self.mask, self.depth, _ = pipefail_readers.mask_shell(self.text, mask_newlines=True, heredocs=spans)
        self.heredocs = dict(spans)
        self.path = path
        self.sourced = {name for name in SOURCED.findall(self.text)}
        self.switches = sorted([(m.start(), False) for m in SETS_ERREXIT.finditer(self.mask)]
                               + [(m.start(), True) for m in CLEARS_ERREXIT.finditer(self.mask)])
        self.runs_under_errexit = (any(not off for _, off in self.switches) or "harness.sh" in self.sourced
                                   or os.path.basename(os.path.dirname(os.path.abspath(path))) == "lib")
        self.commands = Commands(self, 0, len(self.text), 0)

    def is_errexit_off(self, at):
        earlier = [off for offset, off in self.switches if offset < at]
        return bool(earlier) and earlier[-1]

    def closing(self, opening, end):
        """Return the offset of the `)` that closes the `(` at `opening`."""
        k = opening + 1
        while k < end and not (self.depth[k] == self.depth[opening] and self.mask[k] == ")"):
            k += 1
        return k

    def last_substitution(self, words):
        """Return (start, end, level) of the last `$(...)` among an assignment's words, whose status it takes."""
        found = None
        level = self.depth[words[0][0]]
        for start, end in words:
            k = start
            while k < end:
                if self.depth[k] == level and self.mask.startswith("$(", k):
                    close = self.closing(k + 1, end)
                    found = (k + 2, close, level + 1)
                    k = close
                k += 1
        return found

    def line(self, at):
        return self.text.count("\n", 0, at) + 1

    def snippet(self, at):
        return " ".join(self.text[at:self.text.find("\n", at)].split())[:120]


def find_ends(sources):
    """Yield (path, line, shape, what) for each finding over the files, read together."""
    by_name = {os.path.basename(source.path): source for source in sources}
    called = {}         # (path, function) -> [guarded, ...] over every file that knows the function
    bare = {}           # (path, function) -> its first call whose status ends the file
    for source in sources:
        known = {}
        for name in source.sourced:
            if name in by_name and by_name[name] is not source:
                known.update({function: by_name[name] for function in by_name[name].commands.functions})
        known.update({function: source for function in source.commands.functions})
        source.known = known
        for name, at, function, guarded in source.commands.calls:
            if name in known:
                called.setdefault((known[name].path, name), []).append((source, function, guarded, at))
    reached = set()     # functions errexit applies in: called bare, or never called where the scan reads

    def applies(source, function):
        return function is None or (source.path, function) in reached

    for source in sources:
        reached |= {(source.path, function) for function in source.commands.functions
                    if (source.path, function) not in called}
    growing = True
    while growing:
        growing = False
        for key, uses in called.items():
            live = [use for use in uses if use[2] is not True and use[0].runs_under_errexit and applies(use[0], use[1])]
            if key not in reached and any(use[2] is False for use in live):     # errexit is off in a substitution
                reached.add(key)
                growing = True
            if live and key not in bare:
                bare[key] = live[0]
    for source in sources:
        if not source.runs_under_errexit:
            continue
        for function, chain in source.commands.functions.items():
            use = bare.get((source.path, function))
            if chain is not None and use is not None:
                call = f"{use[0].path}:{use[0].line(use[3])}"
                yield (source.path, source.line(chain), "chain",
                       f"{function} ends on it and is not guarded at {call}: {source.snippet(chain)}")
        for at, function in source.commands.anchors:
            if applies(source, function):
                yield source.path, source.line(at), "anchor", source.snippet(at)


def main(paths):
    findings, sources = [], []
    for path in paths:
        try:
            sources.append(Source(path))
        except (OSError, pipefail_readers.Unparsed) as error:
            findings.append((path, 0, "unparsed", str(error)))
    findings += find_ends(sources)
    for path, line, shape, what in sorted(set(findings)):
        print(f"{path}:{line}: {shape}: {what}")
    return 1 if findings else 0


if __name__ == "__main__":
    try:
        status = main(sys.argv[1:])
    except Exception as error:  # the scanner's own defect: exit apart from the findings' status
        print(f"errexit-ends: {type(error).__name__}: {error}", file=sys.stderr)
        status = 2
    sys.exit(status)
