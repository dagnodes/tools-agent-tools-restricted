#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""tests/lib/errexit-ends.py <file>... : report the two shapes that end a test file ahead of its result line.

A test file runs under `set -e` and prints its counts in `finish`, so a command that ends it early leaves neither
a failure nor a count behind. The two shapes read as harmless (ref-section-c3u9 states the shell's side):

  chain    a function that can end on an `&&` chain, called as a command of its own or captured by an assignment:
           a false chain is the function's status, the assignment takes it, and it ends the file. A chain that opens
           on a test and is captured without a function is one too; `"$(cd "${dir}" && pwd)"` is not.
  anchor   a pipeline that opens with a numbered `grep`, captured by an assignment, or the last command of a function
           called or captured so: the anchor that does not match ends the file ahead of the `[[ -z ... ]]` that would
           name it.

A finding in a function names the line the function ends on and the first call whose status ends the file.

`tests/unit/errexit-ends.sh` runs this over the test sources and holds the fixtures that prove each shape on known
input. The quoting and nesting are read by `pipefail-readers.py`, imported from beside this file.

Prints one line per finding, `<file>:<line>: <shape>: <what>`, and exits 1 when it printed any, else 0. A file whose
quoting the scanner does not follow to its end is itself a finding (`unparsed`). An error of the scanner's own exits 2.

What is read: each file that sets errexit, sources the harness, which sets it, or sits in `lib/`, whose files are
sourced under it. A function is known in its own file and in each file whose `source` line names that file; where two
scanned files share the name, the one in a `lib` directory is meant, and every one of them where none is.

What counts as guarded, and is not reported: a command under `if`, `elif`, `while`, `until` or `!`, one with a `&&`
or `||` after it, one in the background, one inside a command or process substitution, and one after `set +e`, each
for a command inside a group or a compound that is guarded as well. A chain ending in `|| ...` takes the status of
that last command and is not reported. A function every call of which is guarded runs without errexit, so what
its body holds is not reported. Each branch of a compound a function ends on is read, and not which one a call takes.

What it does not follow, so a clean report is not a proof: a status the command after a bare call reads (`f; rc=$?`),
a function called by a name held in a variable, through a trap or from a `bash -c` body, a `source` of a name held in
a variable, a `coproc`, and control flow. `set +e` is read by position in the file.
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
FUNCTION = re.compile(r"(?:function[ \t]+([A-Za-z0-9_:.-]+)[ \t]*(?:\([ \t]*\))?|([A-Za-z_][A-Za-z0-9_:.-]*)[ \t]*\([ \t]*\))"
                      r"[ \t\n]*(?=[{(])")
REDIRECTION = re.compile(r"(?:\{[A-Za-z_][A-Za-z0-9_]*\}|[0-9]+)?(?:<<<|<<-?|<>|>>|>\||[<>]&|[<>](?!\())|&>>?")
SETS_ERREXIT = re.compile(r"set[ \t]+(?:-[a-z]*e[a-z]*|-o[ \t]+errexit)(?![a-z])")
CLEARS_ERREXIT = re.compile(r"set[ \t]+(?:\+[a-z]*e[a-z]*|\+o[ \t]+errexit)(?![a-z])")
SOURCED = re.compile(r"^[ \t]*(?:source|\.)[ \t].*?([A-Za-z0-9_.-]+\.sh)", re.M)
NUMBERED = re.compile(r"-[A-Za-z]*n|--line-number$")
TESTS = ("[[ ", "[ ", "test ", "((")
CAPTURED = "captured"
CLOSERS = ("fi", "done", "esac", "}")


class Ends:
    """What the status of a list, a compound or a function can come from: the offsets of the chains and the numbered
    searches it can end on, and the names of the commands it can end with."""

    def __init__(self, chains=(), searches=(), tails=()):
        self.chains, self.searches, self.tails = list(chains), list(searches), list(tails)

    def add(self, other):
        self.chains += other.chains
        self.searches += other.searches
        self.tails += other.tails


class Block:
    """The state of one group, compound or function body while its commands are read."""

    def __init__(self, kind, name=None):
        self.kind, self.name = kind, name
        self.condition = self.pattern = self.negated = False
        self.closed = False         # a compound has ended and only its redirections may follow
        self.awaiting = False       # a `|` was read, so a line feed does not end the list
        self.stages, self.pipelines = [], []
        self.last = Ends()          # the last list of the branch being read
        self.ends = Ends()          # the last lists of the branches read
        self.calls, self.captures = [], []

    def end_branch(self):
        self.ends.add(self.last)
        self.last = Ends()


class Commands:
    """The commands of one span at one nesting level: what it can end on, and the commands errexit applies to."""

    def __init__(self, source, start, end, level):
        self.source = source
        self.calls = []         # (name, offset, function, guarded): each command word, and the function it sits in;
                                # guarded is CAPTURED for a call whose status an unguarded assignment takes
        self.captures = []       # ((shape, offset), function): each unguarded assignment of a substitution ending on one
        self.functions = {}     # name -> Ends
        self.ends = Ends()
        self._read(start, end, level)

    def _read(self, start, end, level):
        mask, depth = self.source.mask, self.source.depth
        blocks = [Block("span")]
        words, operands, i = [], [], start

        def is_word_end(at):
            return depth[at] == level and (mask[at] in " \t\n;&|" or mask[at] in "<>" and mask[at + 1:at + 2] != "(")

        def end_command():
            block = blocks[-1]
            if block.closed:
                block.stages[-1]["operands"] += operands
            elif words or operands:
                block.stages.append({"words": words[:] or operands[:1], "operands": operands[:], "compound": None})
            if words or operands or block.closed:
                block.awaiting = False
            words.clear()
            operands.clear()
            block.closed = False

        def end_pipeline(operator):
            end_command()
            block = blocks[-1]
            if block.stages:
                block.pipelines.append({"stages": block.stages, "negated": block.negated, "then": operator})
            block.stages, block.negated = [], False

        def end_list(background=False):
            end_pipeline(None)
            block = blocks[-1]
            if block.pipelines:
                self._close_list(block, background)
            block.pipelines = []

        def add_compound(block):
            end_command()
            blocks[-1].stages.append({"words": [], "operands": [], "compound": block})
            blocks[-1].closed = True

        def close_block():
            end_list()
            block = blocks.pop()
            block.end_branch()
            if block.kind == "function":
                self.functions[block.name] = block.ends
                self._keep(block, block.name)
            else:
                add_compound(block)

        def read_subshell(block, opening):
            """Read the `( ... )` at `opening` into `block`, and return the offset after it."""
            close = self.source.closing(opening, end)
            inner = Commands(self.source, opening + 1, close, level + 1)
            self.functions.update(inner.functions)
            block.ends = inner.ends
            block.calls = [(name, at, guarded) for name, at, _, guarded in inner.calls]
            block.captures = [at for at, _ in inner.captures]
            return close + 1

        while i < end:
            c = mask[i]
            block = blocks[-1]
            if i in self.source.heredocs:
                i = self.source.heredocs[i]
                continue
            if depth[i] == level and not words and not block.pattern:
                m = FUNCTION.match(mask, i)
                if m:
                    name = m.group(1) or m.group(2)
                    if mask[m.end()] == "{":
                        blocks.append(Block("function", name))
                        i = m.end() + 1
                    else:
                        body = Block("function", name)
                        i = read_subshell(body, m.end())
                        self.functions[name] = body.ends
                        self._keep(body, name)
                    continue
            if depth[i] == level and c in " \t":
                i += 1
                continue
            if c == pipefail_readers.MASKED and self.source.text[i] == "#":
                while i < end and mask[i] != "\n":      # a comment; a quoted `#` opens on its quote
                    i += 1
                continue
            m = REDIRECTION.match(mask, i) if depth[i] == level else None
            if m:
                i = m.end()
                while i < end and mask[i] in " \t":
                    i += 1
                operand = i
                while i < end and not is_word_end(i):
                    i += 1
                operands.append((operand, i))
                continue
            if depth[i] == level and c in "\n;&|":
                two = mask[i:i + 2]
                if two in ("&&", "||"):
                    end_pipeline(two)
                    i += 2
                elif two in (";;", ";&"):
                    end_list()
                    block.end_branch()
                    block.pattern = block.kind == "case"
                    i += 2
                elif c == "|":
                    end_command()
                    block.awaiting = True
                    i += 1 + (two == "|&")
                elif c == ";" and self.source.text[i] == ")":
                    words.clear()               # the words before it are a case arm's pattern
                    block.pattern = False
                    i += 1
                elif c == "\n" and (block.pattern or not words and not operands and (block.awaiting or not block.stages)):
                    i += 1                      # a blank line, or the line feed after `&&`, `||` or `|`
                else:
                    end_list(background=c == "&")
                    i += 1
                continue
            if depth[i] == level and c == "(" and not words:
                group = Block("group")
                i = read_subshell(group, i)
                add_compound(group)
                continue
            word_start = i
            while i < end and not is_word_end(i):
                i += 1
            word = mask[word_start:i]
            if not words and not block.pattern:
                if word == "!":
                    block.negated = not block.negated
                    continue
                if word == "time":
                    continue
                if word in ("if", "while", "until", "for", "select", "case", "{"):
                    opened = Block("group" if word == "{" else word)
                    opened.condition = word not in ("case", "{")
                    opened.pattern = word == "case"
                    blocks.append(opened)
                    continue
                if word in ("then", "do"):
                    end_list()
                    block.condition = False
                    continue
                if word in ("else", "elif"):
                    end_list()
                    block.end_branch()
                    block.condition = word == "elif"
                    continue
            if word in CLOSERS and (not words or block.pattern) and len(blocks) > 1:
                words.clear()
                block.pattern = False
                close_block()
                continue
            words.append((word_start, i))
        while len(blocks) > 1:
            close_block()
        end_list()
        blocks[0].end_branch()
        self.ends = blocks[0].ends
        self._keep(blocks[0], None)

    def _close_list(self, block, background):
        """Read one list: record what errexit applies to in it, and what the branch ends on."""
        for pipeline in block.pipelines:
            guarded = background or block.condition or pipeline["negated"] or pipeline["then"] is not None
            for stage in pipeline["stages"]:
                self._read_substitutions(block, stage["operands"])
                if stage["compound"] is not None:
                    inner = stage["compound"]
                    block.calls += [(name, at, True if guarded else inside) for name, at, inside in inner.calls]
                    block.captures += [] if guarded else inner.captures
                else:
                    self._read_command(block, stage["words"], guarded or self.source.is_errexit_off(stage["words"][0][0]))
        if block.condition:
            return
        block.last = Ends()
        final = block.pipelines[-1]
        if len(block.pipelines) > 1 and block.pipelines[-2]["then"] == "&&":
            block.last.chains.append(first_offset(block.pipelines[0]))
        elif not background and not final["negated"]:
            # Under pipefail a pipeline takes the status of any stage that failed.
            for stage in final["stages"]:
                command = self._command_word(stage["words"])
                if stage["compound"] is not None:
                    block.last.add(stage["compound"].ends)
                elif command:
                    block.last.tails.append(self.source.mask[slice(*command)])
                else:       # an assignment, which takes the status of its last substitution
                    captured = self._read_substitutions(Block("span"), stage["words"])
                    block.last.add(self._captured_ends(captured))
            if is_numbered_search(self.source, final["stages"][0]["words"]):
                block.last.searches.append(final["stages"][0]["words"][0][0])

    def _command_word(self, words):
        """Return the span of the word that names the command, or None for assignments alone."""
        return next((span for span in words if not ASSIGNMENT.match(self.source.mask, *span)), None)

    def _read_command(self, block, words, guarded):
        """Record the command `words` calls, or what an assignment captures."""
        command = self._command_word(words)
        if command:
            block.calls.append((self.source.mask[slice(*command)], command[0], guarded))
            self._read_substitutions(block, words)
            return
        ends = self._captured_ends(self._read_substitutions(block, words))
        if guarded:
            return
        block.calls += [(name, words[0][0], CAPTURED) for name in ends.tails]
        block.captures += [("anchor", words[0][0])] * bool(ends.searches)
        block.captures += [("chain", words[0][0])] * bool(ends.chains)

    def _captured_ends(self, substitution):
        """Return the ends an assignment takes from its last substitution, the chains that open on a test alone.

        `x="$(cd "${dir}" && pwd)"` is to end the file where it fails; a test is false for each case with no work in it.
        """
        if substitution is None:
            return Ends()
        ends = substitution.ends
        return Ends([at for at in ends.chains if self.source.text.startswith(TESTS, at)], ends.searches, ends.tails)

    def _read_substitutions(self, block, spans):
        """Record each call a substitution among the spans makes, all of them guarded, and return the last one read."""
        last = None
        for opening in self.source.substitutions(spans):
            last = Commands(self.source, opening + 1, self.source.closing(opening, len(self.source.mask)),
                            self.source.depth[opening + 1])
            block.calls += [(name, at, True) for name, at, _, _ in last.calls]
        return last

    def _keep(self, block, function):
        self.calls += [(name, at, function, guarded) for name, at, guarded in block.calls]
        self.captures += [(at, function) for at in block.captures]


def first_offset(pipeline):
    """Return the offset a pipeline starts at; a compound has no word of its own, so its first call's stands in."""
    stage = pipeline["stages"][0]
    if stage["words"]:
        return stage["words"][0][0]
    return min([at for _, at, _ in stage["compound"].calls], default=0)


def is_numbered_search(source, spans):
    """Succeed when the command is `grep` with an option that prints line numbers."""
    words = [source.text[start:end] for start, end in spans]
    while words and (words[0] in ("command", "builtin") or ASSIGNMENT.match(words[0])):
        words.pop(0)
    if not words or words[0].rsplit("/", 1)[-1] not in pipefail_readers.GREP_NAMES:
        return False
    options = words[1:words.index("--")] if "--" in words else words[1:]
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
        self.is_library = os.path.basename(os.path.dirname(os.path.abspath(path))) == "lib"
        self.sourced = set(SOURCED.findall(self.text))
        self.switches = sorted([(m.start(), False) for m in SETS_ERREXIT.finditer(self.mask)]
                               + [(m.start(), True) for m in CLEARS_ERREXIT.finditer(self.mask)])
        self.runs_under_errexit = (any(not off for _, off in self.switches) or "harness.sh" in self.sourced
                                   or self.is_library)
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

    def substitutions(self, spans):
        """Yield the offset of the `(` of each command or process substitution the spans hold, outermost ones alone."""
        for start, end in spans:
            k, level = start, self.depth[start]
            array = ASSIGNMENT.match(self.mask, start, end)
            if array and self.mask[array.end():array.end() + 1] == "(":     # the words of an array sit one level in
                k, level = array.end() + 1, level + 1
            while k < end:
                if self.depth[k] == level and self.mask[k] in "$<>" and self.mask[k + 1:k + 2] == "(":
                    yield k + 1
                    k = self.closing(k + 1, len(self.mask))
                k += 1

    def line(self, at):
        return self.text.count("\n", 0, at) + 1

    def snippet(self, at):
        return " ".join(self.text[at:self.text.find("\n", at)].split())[:120]


def resolve_functions(source, sources):
    """Return {function: [the file defining it, ...]} for the functions `source` can call."""
    known = {}
    for name in source.sourced:
        named = [other for other in sources if other is not source and os.path.basename(other.path) == name]
        for library in [other for other in named if other.is_library] or named:
            for function in library.commands.functions:
                known.setdefault(function, []).append(library)
    known.update({function: [source] for function in source.commands.functions})
    return known


def find_ends(sources):
    """Yield (path, line, shape, what) for each finding over the files, read together."""
    uses = {}           # (path, function) -> [(source, function it is called in, guarded, offset), ...]
    known = {source.path: resolve_functions(source, sources) for source in sources}
    functions = {(source.path, name): (source, ends) for source in sources
                 for name, ends in source.commands.functions.items()}
    for source in sources:
        for name, at, function, guarded in source.commands.calls:
            for definer in known[source.path].get(name, ()):
                uses.setdefault((definer.path, name), []).append((source, function, guarded, at))
    # Functions errexit applies in: called as a command of their own where it applies, or not called in what is read.
    reached = {key for key in functions if key not in uses}

    def is_live(use):
        source, function, guarded, _ = use
        return guarded is not True and source.runs_under_errexit and (function is None or (source.path, function) in reached)

    growing = True
    while growing:
        found = {key for key in functions if any(use[2] is False and is_live(use) for use in uses.get(key, ()))}
        growing = not found <= reached
        reached |= found
    ending = {}         # (path, function) -> the first call whose status ends the file
    for key in functions:
        live = [use for use in uses.get(key, ()) if is_live(use)]
        if live:
            ending.setdefault(key, live[0])
            # A captured function's status is that of the function it ends with, where errexit is off.
            pending, seen = [(key, use) for use in live if use[2] == CAPTURED], {key}
            while pending:
                (path, name), use = pending.pop()
                for tail in functions[(path, name)][1].tails:
                    for definer in known[path].get(tail, ()):
                        if (definer.path, tail) not in seen:
                            seen.add((definer.path, tail))
                            ending.setdefault((definer.path, tail), use)
                            pending.append(((definer.path, tail), use))
    for (path, name), (source, _, _, at) in ending.items():
        definer, ends = functions[(path, name)]
        call = f"{name} ends on it and is not guarded at {source.path}:{source.line(at)}"
        for shape, offsets in (("chain", ends.chains), ("anchor", ends.searches)):
            for offset in offsets:
                yield path, definer.line(offset), shape, f"{call}: {definer.snippet(offset)}"
    for source in sources:
        for (shape, at), function in source.commands.captures:
            if source.runs_under_errexit and (function is None or (source.path, function) in reached):
                yield source.path, source.line(at), shape, source.snippet(at)


def main(paths):
    findings, sources = [], []
    for path in sorted(set(paths)):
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
