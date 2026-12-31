#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# /usr/local/lib/ai-tools/project-permissions.lib.sh
# The POSIX ACL a claim grants on a project tree, and the per-path checks that read whether a path carries
# what the claim gives it. ai-tools-setfacl applies the specification; the claim (ai-tools) collects its drift
# and verifies its repairs with the checks, so the verifier tests the entries the helper writes rather than a copy
# of them. It also holds the calculation of whether a mask a writer would write gives another account's named entry
# a permission (ai_tools_project_permissions__find_entry_gaining_permissions), which each writer of a project path's
# mask and each reader predicting one decides from, passing the masks the write proposes, so two components
# cannot decide one ACL two ways.
#
# The ACLs of a tree are read in Python, over a whole list for the claim and for a clone's opening, and for one
# directory at a time for a walk that decides each at its turn
# (ai_tools_project_permissions__read_directory_acl_records, which ai-tools-setgid runs as a coprocess). One renderer
# writes the ACL text of each.
#
# Sourcing the library defines functions and does not touch the filesystem or resolve a name. The specification is
# a pure function over the identities its caller passes: the helper passes names, the checks pass numeric ids, which is
# the form `getfacl --numeric` prints them in. The checks read -- `restorecon -n`, `getfacl`, `stat`, `lstat` --
# and do not write anything but the caller's own work directory. Each resolves an output it cannot read to `unknown`,
# never to `match`, and runs its tools under LC_ALL=C, since a translated message or file type would not parse. Its
# domain rule is cli.rule.md.

if [[ -n "${_AI_TOOLS_PROJECT_PERMISSIONS__LOADED:-}" ]]; then
    return 0
fi
readonly _AI_TOOLS_PROJECT_PERMISSIONS__LOADED=1

# The operators group, whose entries the layout grants on the shared clone area (layout.lib.sh), so a project created
# or claimed there carries them by design. On a path strictly under the clone area the calculation passes over this
# group's entries, as it passes over the operator's and the sandbox group's: its members are the operators,
# and the sandbox account is not one. Elsewhere its entry is another account's
# (ai_tools_project_permissions__get_exempt_group_id).
readonly AI_TOOLS_PROJECT_PERMISSIONS__OPERATORS_GROUP="ai-ops"

# The clone area, the one definition its readers share: the exempt group's decision and relabel.lib.sh's static-label
# test. It is a constant of this root-owned file and not an environment name, so a root helper and the claim's
# owner-side read decide a path alike, and the CLI's operator-set AI_TOOLS_SANDBOX_ROOT does not move it.
readonly AI_TOOLS_PROJECT_PERMISSIONS__SANDBOX_ROOT="/var/opt/ai-tools/sandbox-projects"

# ai_tools_project_permissions__read_operators_group_id <output-variable>  -- set <output-variable> to the id
# AI_TOOLS_PROJECT_PERMISSIONS__OPERATORS_GROUP has in the group database, and return 0. Returns 1 with the variable
# empty where the group does not resolve to an id, and the exempt group is then none everywhere.
ai_tools_project_permissions__read_operators_group_id() {
    local -n _operators_group_id_out="$1"
    local _entry="" _name _password _id
    _operators_group_id_out=""
    _entry="$(getent group "${AI_TOOLS_PROJECT_PERMISSIONS__OPERATORS_GROUP}" 2>/dev/null)" || return 1
    IFS=: read -r _name _password _id _ <<< "${_entry}"
    [[ "${_id}" =~ ^[0-9]+$ ]] || return 1
    _operators_group_id_out="${_id}"
}

# ai_tools_project_permissions__get_exempt_group_id <output-variable> <canonical-path> <operators-gid>  -- set
# <output-variable> to the group whose entries the calculation passes over on <canonical-path>, its <exempt-gid>
# (ai_tools_project_permissions__find_entry_gaining_permissions): <operators-gid> for a path strictly
# under AI_TOOLS_PROJECT_PERMISSIONS__SANDBOX_ROOT, compared by path component, and the empty string at the area itself,
# outside it, and where <operators-gid> is not an id. Every reader of a project path's ACL passes the group this gives
# for that path. Pure.
ai_tools_project_permissions__get_exempt_group_id() {
    local -n _exempt_group_id_out="$1"
    local _path="$2" _operators_gid="$3" _below
    _exempt_group_id_out=""
    [[ "${_operators_gid}" =~ ^[0-9]+$ && "${_path}" == "${AI_TOOLS_PROJECT_PERMISSIONS__SANDBOX_ROOT}/"* ]] || return 0
    _below="${_path#"${AI_TOOLS_PROJECT_PERMISSIONS__SANDBOX_ROOT}/"}"
    [[ -n "${_below}" ]] || return 0
    _exempt_group_id_out="${_operators_gid}"
}

# ai_tools_project_permissions__build_acl_specification <output-variable> <operator> <sandbox-group>  -- set
# <output-variable> to the `setfacl -m` specification a claim applies: the operator's named grant and the sandbox
# group's, each `rwx`, and `other::---`. It does not carry a mask entry: the mask decides what each named entry grants
# in effect, and ai-tools-setfacl sets it per path to the owner's permissions
# (ai_tools_project_permissions__get_owner_permissions), so a path gives the agent what its owner has. A `rwX` here
# would resolve `X` from the entries a file inherited. Returns 1 with the variable empty when an identity is empty
# or holds a character outside `[A-Za-z0-9._-]`, since a `,` or `:` in one would add an entry of its own
# to the specification; returns 2 on an invalid variable name.
ai_tools_project_permissions__build_acl_specification() {
    local _output="$1" _operator="$2" _group="$3"
    [[ "${_output}" =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]] || return 2
    printf -v "${_output}" '%s' ''
    local LC_ALL=C
    [[ "${_operator}" =~ ^[A-Za-z0-9_][A-Za-z0-9._-]*$ ]] || return 1
    [[ "${_group}" =~ ^[A-Za-z0-9_][A-Za-z0-9._-]*$ ]] || return 1
    printf -v "${_output}" 'user:%s:rwx,group:%s:rwx,other::---' "${_operator}" "${_group}"
}

# ai_tools_project_permissions__get_owner_permissions <output-variable> <octal-mode>  -- set <output-variable> to the
# owner's permissions in <octal-mode> as a three-character string (`rwx`, `rw-`, `r--`, `r-x`, ...), the mask a claim
# gives the path. The owner's bits are read because on a path carrying an ACL the group bits of the mode are the mask,
# and git records the owner's execute bit; a mask copying them does not give the group class a permission the owner
# lacks, so a read-only file stays read-only to the agent. Returns 1 with the variable empty when <octal-mode>
# is not an octal number of at most four digits; returns 2 on an invalid variable name.
ai_tools_project_permissions__get_owner_permissions() {
    local _output="$1" _mode="$2" _letters=rwx _result="" _bits _index
    [[ "${_output}" =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]] || return 2
    printf -v "${_output}" '%s' ''
    [[ "${_mode}" =~ ^[0-7]{1,4}$ ]] || return 1
    _bits=$(( (8#${_mode} >> 6) & 7 ))
    for _index in 0 1 2; do
        if (( _bits & (4 >> _index) )); then _result+="${_letters:_index:1}"; else _result+=-; fi
    done
    printf -v "${_output}" '%s' "${_result}"
}

# ai_tools_project_permissions__find_entry_gaining_permissions <output-variable> <acl-text> <access-mask>
# <default-mask> <operator-uid> <sandbox-uid> <sandbox-gid> <exempt-gid>  -- set <output-variable> to the first line
# of <acl-text> that is a named entry for another account and holds a permission bit the mask its caller would write
# adds to the mask the entry is under now, and return 0: with that write the entry gains the bit in effect
# (`entry & proposed & ~current`). Another account is a user other than <operator-uid> and <sandbox-uid>, or a group
# other than <sandbox-gid> and <exempt-gid>, which may be empty. An access entry is compared with <access-mask>
# and the access ACL's mask, a default entry with <default-mask> and the default ACL's mask. An empty <default-mask> is
# a caller that does not write a default, distinct from `---`, and no default entry is named for it. The owning group's
# entry, `group::`, is not read: a caller writing a mask on a path whose group is not the sandbox group reads it itself.
# Returns 1 with the variable empty when no entry gains a bit, and 2 with the variable empty when <acl-text>
# does not parse as `getfacl --omit-header --numeric --no-effective` writes it
# (_ai_tools_project_permissions__parse_acl_text, before any entry is read), a mask is not an `rwx` triple, an id holds
# a character other than a digit, or <output-variable> does not name a shell variable. Pure: it reads its arguments
# alone.
ai_tools_project_permissions__find_entry_gaining_permissions() {
    local _output="$1" _text="$2" _access_mask="$3" _default_mask="$4" _operator_uid="$5" _sandbox_uid="$6"
    local _sandbox_gid="$7" _exempt_gid="${8-}"
    local LC_ALL=C _line _rest _tag _qualifier _permissions _proposed _current _index
    local -A _gaining_access=() _gaining_default=()
    [[ "${_output}" =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]] || return 2
    printf -v "${_output}" '%s' ''
    [[ "${_operator_uid}" =~ ^[0-9]+$ && "${_sandbox_uid}" =~ ^[0-9]+$ && "${_sandbox_gid}" =~ ^[0-9]+$ ]] || return 2
    [[ "${_exempt_gid}" =~ ^[0-9]*$ ]] || return 2
    [[ "${_access_mask}" =~ ^[r-][w-][x-]$ ]] || return 2
    [[ -z "${_default_mask}" || "${_default_mask}" =~ ^[r-][w-][x-]$ ]] || return 2
    _ai_tools_project_permissions__parse_acl_text "${_text}" _gaining_access _gaining_default || return 2
    while IFS= read -r _line; do
        [[ -n "${_line}" ]] || continue
        _rest="${_line#default:}"
        IFS=: read -r _tag _qualifier _permissions <<< "${_rest}"
        [[ -n "${_qualifier}" ]] || continue
        case "${_tag}:${_qualifier}" in
            "user:${_operator_uid}"|"user:${_sandbox_uid}"|"group:${_sandbox_gid}") continue ;;
        esac
        [[ -z "${_exempt_gid}" || "${_tag}:${_qualifier}" != "group:${_exempt_gid}" ]] || continue
        if [[ "${_line}" == default:* ]]; then
            [[ -n "${_default_mask}" ]] || continue
            _proposed="${_default_mask}" _current="${_gaining_default[mask:]}"
        else
            _proposed="${_access_mask}" _current="${_gaining_access[mask:]}"
        fi
        for _index in 0 1 2; do
            [[ "${_permissions:_index:1}" != - && "${_proposed:_index:1}" != - && "${_current:_index:1}" == - ]] \
                || continue
            printf -v "${_output}" '%s' "${_line}"
            return 0
        done
    done <<< "${_text}"
    return 1
}

# _ai_tools_project_permissions__read_capture <file> <output-variable>  -- set <output-variable> to the whole content
# of a stream a check captured, and return 0. Returns 1 with the variable empty when the file is missing, is anything
# but a regular file, fails to read, or holds a NUL: a shell string cannot carry one, and a read that stopped at it
# would hide every byte after it. The length read is compared with the file's size, so a short read is refused as well.
_ai_tools_project_permissions__read_capture() {
    local _file="$1" _size
    local -n _capture_out="$2"
    local LC_ALL=C
    _capture_out=""
    [[ -f "${_file}" && ! -L "${_file}" && -r "${_file}" ]] || return 1
    _size="$(stat -c '%s' -- "${_file}" 2>/dev/null)" || return 1
    if IFS= LC_ALL=C read -r -d '' _capture_out 2>/dev/null < "${_file}"; then
        _capture_out=""
        return 1
    fi
    if (( ${#_capture_out} != _size )); then
        _capture_out=""
        return 1
    fi
}

# ── SELinux label ────────────────────────────────────────────────────────────────────────────────────────────────────

# ai_tools_project_permissions__get_context_type <output-variable> <context>  -- set <output-variable> to the type
# of a SELinux context shaped user:role:type:level, where the level may carry `:`-joined categories, and return 0. Each
# field is held to the characters a policy identifier and an MLS level are written with, so a context of any other shape
# -- a space in it, an empty field -- returns 1 with the variable empty, and two malformed contexts cannot yield empty
# types that compare equal.
ai_tools_project_permissions__get_context_type() {
    local -n _context_type_out="$1"
    local LC_ALL=C
    local pattern='^[A-Za-z0-9_.-]+:[A-Za-z0-9_.-]+:([A-Za-z0-9_.-]+):[A-Za-z0-9_.,:-]+$'
    _context_type_out=""
    [[ "$2" =~ ${pattern} ]] || return 1
    _context_type_out="${BASH_REMATCH[1]}"
}

# ai_tools_project_permissions__parse_restorecon_record <record> <path-var> <from-type-var> <to-type-var>  -- split one
# `restorecon -v` record, `Would relabel <path> from <context> to <context>` without its LF, into the path and the two
# types. Both contexts are cut from the right: a context does not hold a space, while a path may hold ` from `
# or ` to `. Returns 1 with every variable empty when the record has another shape or either context does not validate.
ai_tools_project_permissions__parse_restorecon_record() {
    local _record="$1"
    local -n _split_path="$2" _split_from="$3" _split_to="$4"
    local LC_ALL=C _rest _from_context _to_context
    _split_path="" _split_from="" _split_to=""
    [[ "${_record}" == "Would relabel "* ]] || return 1
    _rest="${_record#Would relabel }"
    [[ "${_rest}" == *" to "* ]] || return 1
    _to_context="${_rest##* to }"
    _rest="${_rest% to *}"
    [[ "${_rest}" == *" from "* ]] || return 1
    _from_context="${_rest##* from }"
    _rest="${_rest% from *}"
    if [[ -z "${_rest}" ]] \
            || ! ai_tools_project_permissions__get_context_type _split_from "${_from_context}" \
            || ! ai_tools_project_permissions__get_context_type _split_to "${_to_context}"; then
        _split_from="" _split_to=""
        return 1
    fi
    _split_path="${_rest}"
}

# ai_tools_project_permissions__check_label <path> <work-dir> <outcome-var> <from-type-var> <to-type-var>  --
# the single-path form of the batch's label test: `restorecon -n -v -F -- <path>`, not recursive. <outcome-var> gets
# `match` on complete output (exit 0, empty stderr, a capture read whole) that has no record, or one record for these
# exact bytes whose two types agree (the user, role or range alone differ, which a claim does not count); `drift`
# for that record with the types differing, both type variables set; `unknown` for anything else. The record is matched
# by its known prefix, so a path holding LF, whose record spans two lines, is read like any other. The captured streams
# are written into <work-dir>.
ai_tools_project_permissions__check_label() {
    local _path="$1" _work="$2"
    local -n _label_outcome="$3" _label_from="$4" _label_to="$5"
    local LC_ALL=C _status=0 _stdout="" _prefix _rest
    _label_outcome=unknown _label_from="" _label_to=""
    { LC_ALL=C restorecon -n -v -F -- "${_path}" \
        > "${_work}/label-check.out" 2> "${_work}/label-check.err"; } 2>/dev/null || _status=$?
    (( _status == 0 )) || return 0
    [[ -f "${_work}/label-check.err" && ! -s "${_work}/label-check.err" ]] || return 0
    _ai_tools_project_permissions__read_capture "${_work}/label-check.out" _stdout || return 0
    if [[ -z "${_stdout}" ]]; then
        _label_outcome=match
        return 0
    fi
    _prefix="Would relabel ${_path} from "
    [[ "${_stdout}" == "${_prefix}"* && "${_stdout}" == *$'\n' ]] || return 0
    _rest="${_stdout#"${_prefix}"}"
    _rest="${_rest%$'\n'}"
    [[ "${_rest}" != *$'\n'* && "${_rest}" == *" to "* ]] || return 0
    if ! ai_tools_project_permissions__get_context_type _label_from "${_rest% to *}" \
            || ! ai_tools_project_permissions__get_context_type _label_to "${_rest##* to }"; then
        _label_from="" _label_to=""
        return 0
    fi
    if [[ "${_label_from}" == "${_label_to}" ]]; then
        _label_outcome=match
    else
        _label_outcome=drift
    fi
}

# ai_tools_project_permissions__check_label_batch <list-file> <work-dir> <listed-set> <drift-map> [-i]  -- one
# non-recursive dry run over the NUL-separated paths in <list-file>, `restorecon -n -v -F -0 [-i] -f -`, its stdout
# and stderr captured apart into <work-dir>. <listed-set> is the caller's associative array keyed by each listed path's
# exact bytes, none holding LF; <drift-map> receives `<from-type> TAB <to-type>` under each path whose valid record
# shows the two types differing.
#
# Returns 0 on complete output: exit 0, empty stderr, a capture read whole, and every line an LF-terminated valid record
# naming a listed path once. Only then does a listed path absent from <drift-map> match. Returns 1 otherwise,
# and <drift-map> holds only the drift records the output carried whole: every other listed path is unknown, a final
# line without its LF is not read, and a record naming a path outside the set is not evidence about any path. `-i` skips
# a listed path that does not exist, which the collection passes and the verification does not (cli.rule.md).
ai_tools_project_permissions__check_label_batch() {
    local _list="$1" _work="$2" _ignore_missing="${5:-}"
    local -n _batch_listed="$3" _batch_drift="$4"
    local LC_ALL=C _status=0 _incomplete=0 _output="" _line _path _from _to
    local -a _arguments=(-n -v -F -0) _lines=()
    local -A _seen=()
    [[ "${_ignore_missing}" == -i ]] && _arguments+=(-i)
    { LC_ALL=C restorecon "${_arguments[@]}" -f - < "${_list}" \
        > "${_work}/label-batch.out" 2> "${_work}/label-batch.err"; } 2>/dev/null || _status=$?
    (( _status == 0 )) || _incomplete=1
    [[ -f "${_work}/label-batch.err" && ! -s "${_work}/label-batch.err" ]] || _incomplete=1
    if ! _ai_tools_project_permissions__read_capture "${_work}/label-batch.out" _output; then
        _incomplete=1
        _output=""
    fi
    if [[ -n "${_output}" && "${_output}" != *$'\n' ]]; then
        _incomplete=1
        if [[ "${_output}" == *$'\n'* ]]; then _output="${_output%$'\n'*}"$'\n'; else _output=""; fi
    fi
    [[ -n "${_output}" ]] && mapfile -t _lines <<< "${_output%$'\n'}"
    for _line in "${_lines[@]}"; do
        if ! ai_tools_project_permissions__parse_restorecon_record "${_line}" _path _from _to \
                || [[ -z "${_batch_listed[${_path}]+set}" || -n "${_seen[${_path}]+set}" ]]; then
            _incomplete=1
            continue
        fi
        _seen["${_path}"]=1
        [[ "${_from}" != "${_to}" ]] && _batch_drift["${_path}"]="${_from}"$'\t'"${_to}"
    done
    return "${_incomplete}"
}

# ── Absence ──────────────────────────────────────────────────────────────────────────────────────────────────────────

# ai_tools_project_permissions__read_lstat_outcomes <list-file> <work-dir> <outcome-array>  -- look up each
# NUL-separated path in <list-file> with an errno-preserving lstat and fill the caller's indexed <outcome-array>,
# in list order, with `exists`, `gone` (ENOENT or ENOTDIR: no entry at that path), or `unknown` (any other error: EACCES
# from an ancestor without search permission for the caller, ELOOP, EIO). A dangling symlink exists. The paths stay
# bytes from the file to os.lstat, so a name that is not UTF-8 is looked up as it is. python3 failing, a list whose last
# path does not end in a NUL, a token outside those three, or a count differing from the list's makes every entry
# `unknown`, since a list cut inside a path names a path that was not listed; a list the redirect fails to open returns
# 1 with the array empty. `-I` keeps the interpreter from importing a module out of the caller's working
# directory.
ai_tools_project_permissions__read_lstat_outcomes() {
    local _list="$1" _work="$2"
    local -n _lstat_out="$3"
    local -a _paths=() _tokens=()
    local _status=0 _token _index
    _lstat_out=()
    mapfile -d '' -t _paths 2>/dev/null < "${_list}" || return 1
    { /usr/bin/python3 -I -c '
import errno, os, sys
data = sys.stdin.buffer.read()
if data and not data.endswith(b"\0"):
    sys.stderr.write("the path list ends inside a path\n")
    sys.exit(3)
paths = data.split(b"\0")[:-1]
for path in paths:
    try:
        os.lstat(path)
        token = "exists"
    except OSError as error:
        token = "gone" if error.errno in (errno.ENOENT, errno.ENOTDIR) else "unknown"
    sys.stdout.write(token + "\n")
' < "${_list}" > "${_work}/lstat.out" 2> "${_work}/lstat.err"; } 2>/dev/null || _status=$?
    mapfile -t _tokens 2>/dev/null < "${_work}/lstat.out" || _tokens=()
    if (( _status != 0 )) || [[ -s "${_work}/lstat.err" ]] || (( ${#_tokens[@]} != ${#_paths[@]} )); then
        _tokens=()
    fi
    for _token in "${_tokens[@]}"; do
        case "${_token}" in
            exists|gone|unknown) ;;
            *) _tokens=(); break ;;
        esac
    done
    for _index in "${!_paths[@]}"; do
        _lstat_out[_index]="${_tokens[_index]:-unknown}"
    done
}

# ── Group and ACL ────────────────────────────────────────────────────────────────────────────────────────────────────

# ai_tools_project_permissions__parse_acl <capture-file> <access-map> <default-map>  -- parse a captured
# `getfacl --absolute-names --omit-header --numeric --no-effective` output into two associative arrays keyed
# `<tag>:<qualifier>` (`user:`, `user:1000`, `group:`, `mask:`, `other:`), each value an `rwx` triple; the `default:`
# entries go into <default-map>, which stays empty when the path has none. Returns 0 when every set present is
# structurally complete: exactly one `user::`, `group::` and `other::` entry, no tag and qualifier twice, and a `mask::`
# wherever a named entry is present (acl(5)). Returns 1 -- the ACL is unknown -- on a capture that is not read whole
# (_ai_tools_project_permissions__read_capture), a line that does not parse (a blank separator line is accepted),
# or a set that is incomplete.
ai_tools_project_permissions__parse_acl() {
    local _capture_text=""
    # A capture that did not read parses as the empty text, which clears both maps and returns 1: an empty set
    # has no `user::` entry.
    _ai_tools_project_permissions__read_capture "$1" _capture_text || _capture_text=""
    _ai_tools_project_permissions__parse_acl_text "${_capture_text}" "$2" "$3"
}

# _ai_tools_project_permissions__parse_acl_text <acl-text> <access-map> <default-map>  -- the parse
# ai_tools_project_permissions__parse_acl makes, over the text itself rather than a capture file, with the same maps
# and the same statuses.
_ai_tools_project_permissions__parse_acl_text() {
    local _text="$1"
    local -n _acl_access="$2" _acl_default="$3"
    local LC_ALL=C _line _set _key
    local pattern='^(default:)?(user|group|mask|other):([0-9]*):([r-][w-][x-])$'
    local -a _lines=()
    _acl_access=() _acl_default=()
    [[ -n "${_text}" ]] && mapfile -t _lines <<< "${_text%$'\n'}"
    for _line in "${_lines[@]}"; do
        [[ -z "${_line}" ]] && continue
        [[ "${_line}" =~ ${pattern} ]] || return 1
        _key="${BASH_REMATCH[2]}:${BASH_REMATCH[3]}"
        case "${BASH_REMATCH[2]}" in
            mask|other) [[ -z "${BASH_REMATCH[3]}" ]] || return 1 ;;
        esac
        if [[ -n "${BASH_REMATCH[1]}" ]]; then
            [[ -z "${_acl_default[${_key}]+set}" ]] || return 1
            _acl_default["${_key}"]="${BASH_REMATCH[4]}"
        else
            [[ -z "${_acl_access[${_key}]+set}" ]] || return 1
            _acl_access["${_key}"]="${BASH_REMATCH[4]}"
        fi
    done
    for _set in _acl_access _acl_default; do
        local -n _acl_set="${_set}"
        if [[ "${_set}" == _acl_default && "${#_acl_set[@]}" -eq 0 ]]; then
            unset -n _acl_set
            continue
        fi
        [[ -n "${_acl_set[user:]+set}" && -n "${_acl_set[group:]+set}" && -n "${_acl_set[other:]+set}" ]] || return 1
        for _key in "${!_acl_set[@]}"; do
            if [[ "${_key}" =~ ^(user|group):[0-9]+$ && -z "${_acl_set[mask:]+set}" ]]; then
                return 1
            fi
        done
        unset -n _acl_set
    done
    return 0
}

# ai_tools_project_permissions__read_acl <path> <work-dir> <access-map> <default-map>  -- read <path>'s ACL by name
# with getfacl, capturing both streams into <work-dir>, and parse it (ai_tools_project_permissions__parse_acl). Returns
# 1 on a getfacl failure, any stderr, or a parse failure. group_check reads through a pinned descriptor instead.
ai_tools_project_permissions__read_acl() {
    local _path="$1" _work="$2" _status=0
    { LC_ALL=C getfacl --absolute-names --omit-header --numeric --no-effective -- "${_path}" \
        > "${_work}/acl.out" 2> "${_work}/acl.err"; } 2>/dev/null || _status=$?
    (( _status == 0 )) || return 1
    [[ -f "${_work}/acl.err" && ! -s "${_work}/acl.err" ]] || return 1
    ai_tools_project_permissions__parse_acl "${_work}/acl.out" "$3" "$4"
}

# ai_tools_project_permissions__get_effective_permissions <output-variable> <acl-map> <key>  -- set <output-variable>
# to the permissions entry <key> of a parsed set grants in effect, or to the empty string when the set does not carry
# the entry. The mask limits named-user entries, `group::` and named-group entries alone; `user::` and `other::` are
# read as they are (acl(5)).
ai_tools_project_permissions__get_effective_permissions() {
    local -n _effective_out="$1" _effective_set="$2"
    local _key="$3" _entry _mask _index _result=""
    _effective_out=""
    [[ -n "${_effective_set[${_key}]+set}" ]] || return 0
    _entry="${_effective_set[${_key}]}"
    case "${_key}" in
        user:|other:) _effective_out="${_entry}"; return 0 ;;
    esac
    _mask="${_effective_set[mask:]:-rwx}"
    for _index in 0 1 2; do
        if [[ "${_entry:_index:1}" != - && "${_mask:_index:1}" != - ]]; then
            _result+="${_entry:_index:1}"
        else
            _result+=-
        fi
    done
    _effective_out="${_result}"
}

# _ai_tools_project_permissions__read_pinned <path> <work-dir> <output-variable>  -- read one filesystem object's owner,
# group, mode, type and ACL, all from the same object. The path's own identity and type are read without following it;
# a child opens the path, reads the identity, owner, group, mode and type through that descriptor
# into <work-dir>/pinned.stat, and runs getfacl on the descriptor into <work-dir>/acl.out and acl.err; the path's
# identity is read again afterwards. <output-variable> gets `<uid> <gid> <mode> <type>`. Returns 0 when the descriptor's
# object is the path's before and after; 2 with the variable holding the type when the path is neither a regular file
# nor a directory (not opened, so a FIFO does not block the open); 1 otherwise. The child is bounded by `timeout`, since
# a path replaced by a FIFO between the first read and the open blocks it. What it returns is an observation
# of that object, not a guarantee against a later change.
_ai_tools_project_permissions__read_pinned() {
    local _path="$1" _work="$2" _before="" _after="" _pinned="" _status=0
    local -n _pinned_out="$3"
    local LC_ALL=C
    _pinned_out=""
    _before="$(LC_ALL=C stat -c '%d:%i %F' -- "${_path}" 2>/dev/null)" || return 1
    case "${_before#* }" in
        directory|"regular file"|"regular empty file") ;;
        *) _pinned_out="${_before#* }"; return 2 ;;
    esac
    # shellcheck disable=SC2016  # the $1, $2 and ${fd} are the child's
    { LC_ALL=C timeout 10 bash -c '
        exec {fd}< "$1" || exit 3
        stat -L -c "%d:%i %u %g %a %F" "/proc/self/fd/${fd}" > "$2/pinned.stat" || exit 4
        getfacl --absolute-names --omit-header --numeric --no-effective -- "/proc/self/fd/${fd}" \
            > "$2/acl.out" 2> "$2/acl.err" || exit 5
    ' _ "${_path}" "${_work}"; } 2>/dev/null || _status=$?
    (( _status == 0 )) || return 1
    [[ -f "${_work}/acl.err" && ! -s "${_work}/acl.err" ]] || return 1
    _ai_tools_project_permissions__read_capture "${_work}/pinned.stat" _pinned || return 1
    _pinned="${_pinned%$'\n'}"
    _after="$(LC_ALL=C stat -c '%d:%i %F' -- "${_path}" 2>/dev/null)" || return 1
    [[ "${_after}" == "${_before}" && "${_pinned%% *}" == "${_before%% *}" ]] || return 1
    _pinned_out="${_pinned#* }"
}

# ai_tools_project_permissions__check_group <path> <work-dir> <operator-uid> <sandbox-uid> <sandbox-gid> <exempt-gid>
# <outcome-var> <detail-var>  -- test the postconditions a claim's group and ACL repair establishes on <path>, reading
# the owner, group, mode and ACL from one pinned object (_ai_tools_project_permissions__read_pinned) and deciding them
# with _ai_tools_project_permissions__evaluate_group. <outcome-var> gets `match` when every one holds, `drift`
# with <detail-var> naming the first that does not, or `unknown` with <detail-var> naming what could not be read;
# a symlink, FIFO, device or socket is `unknown`, since the repair does not apply to it, and so is an object other
# than the one the path names. <exempt-gid> is the group the walk passes over on <path>
# (ai_tools_project_permissions__get_exempt_group_id), the empty string where it passes over none; it is required,
# so a caller cannot leave it out and read an entry the walk passes over.
ai_tools_project_permissions__check_group() {
    local _path="$1" _work="$2" _read="" _status=0 _uid _gid _mode _type
    local -n _group_outcome="$7" _group_detail="$8"
    _group_outcome=unknown _group_detail=""
    _ai_tools_project_permissions__read_pinned "${_path}" "${_work}" _read || _status=$?
    case "${_status}" in
        0) ;;
        2) _group_detail="a ${_read} does not take the project ACL"; return 0 ;;
        *) _group_detail="its owner, group, mode and ACL could not be read from one object"; return 0 ;;
    esac
    IFS=' ' read -r _uid _gid _mode _type <<< "${_read}"
    _ai_tools_project_permissions__evaluate_group "${_uid}" "${_gid}" "${_mode}" "${_type}" "${_work}/acl.out" \
        "$3" "$4" "$5" "$6" "$7" "$8"
}

# ai_tools_project_permissions__check_group_fd <fd> <work-dir> <operator-uid> <sandbox-uid> <sandbox-gid> <exempt-gid>
# <outcome-var> <detail-var>  -- ai_tools_project_permissions__check_group over a descriptor the caller holds,
# for a root helper that changed the inode through /proc/self/fd/<fd>: the owner, group, mode and type are read
# with `stat -L` and the ACL with getfacl through that link, into <work-dir>/acl.out and acl.err, so both name
# the object the caller changed. The outcomes are check_group's; a read that fails or writes to stderr is `unknown`.
ai_tools_project_permissions__check_group_fd() {
    local _fd="$1" _work="$2" _read="" _status=0 _uid _gid _mode _type
    local -n _group_fd_outcome="$7" _group_fd_detail="$8"
    local LC_ALL=C
    _group_fd_outcome=unknown _group_fd_detail=""
    _read="$(stat -L -c '%u %g %a %F' -- "/proc/self/fd/${_fd}" 2>/dev/null)" || _read=""
    { getfacl --absolute-names --omit-header --numeric --no-effective -- "/proc/self/fd/${_fd}" \
        > "${_work}/acl.out" 2> "${_work}/acl.err"; } 2>/dev/null || _status=$?
    if [[ -z "${_read}" ]] || (( _status != 0 )) || [[ ! -f "${_work}/acl.err" || -s "${_work}/acl.err" ]]; then
        _group_fd_detail="its owner, group, mode and ACL could not be read from the descriptor"
        return 0
    fi
    IFS=' ' read -r _uid _gid _mode _type <<< "${_read}"
    _ai_tools_project_permissions__evaluate_group "${_uid}" "${_gid}" "${_mode}" "${_type}" "${_work}/acl.out" \
        "$3" "$4" "$5" "$6" "$7" "$8"
}

# _ai_tools_project_permissions__evaluate_group <uid> <gid> <mode> <type> <acl-file> <operator-uid> <sandbox-uid>
# <sandbox-gid> <exempt-gid> <outcome-var> <detail-var>  -- decide the claim's group and ACL postconditions from one
# object's
# readings: its numeric owner, group, octal mode, `stat` %F type, and its ACL as getfacl --numeric --no-effective wrote
# it to <acl-file>. <outcome-var> gets `match` when every one holds, `drift` with <detail-var> naming the first that
# does not, or `unknown` with <detail-var> naming what could not be read. In order:
#   * the type is a regular file or a directory;
#   * its owner, by numeric UID, is the operator or the sandbox account (the helper's own eligibility rule, so a path
#     the helper refused cannot pass on a group and ACL that already matched);
#   * it is not owner-only (the claim honours that seal, and the path is still not shared);
#   * it does not hold an entry for another account that the claim's mask would bring into effect
#     (ai_tools_project_permissions__find_entry_gaining_permissions, passed the masks ai-tools-setfacl writes
#     and <exempt-gid>): the claim's helpers leave such a path, so the detail names the entry, and an ACL
#     the calculation does not read is `unknown`;
#   * its group is the sandbox group, and a directory carries setgid;
#   * each named entry of the specification is written `rwx`, as the repair writes it, and grants in effect exactly
#     the owner's permissions (ai_tools_project_permissions__get_owner_permissions), the mask the repair sets, so
#     a permission the owner lacks is drift, and so is an entry written narrower under a mask that hides it, which
#     the owner's later `chmod g+x` would not reach; `other::` is `---`; on a directory the default set grants `rwx`
#     and `other::---`;
#   * a named entry for <sandbox-uid> itself, which decides that account's access ahead of every group entry
#     (acl(5)), grants in effect what the group entry does: in the access set on an object the sandbox account does not
#     own, whose owner entry decides otherwise, and in a directory's default set whoever owns it, since a child created
#     under it can be another account's. The claim's traverse grant writes such an entry, `--x`, on a directory.
_ai_tools_project_permissions__evaluate_group() {
    local _uid="$1" _gid="$2" _mode="$3" _type="$4" _acl_file="$5" _operator_uid="$6" _sandbox_uid="$7"
    local _sandbox_gid="$8" _exempt_gid="$9"
    local -n _evaluate_outcome="${10}" _evaluate_detail="${11}"
    local LC_ALL=C _specification _entry _key _need _set_need _have _set _written
    local -A _access=() _default=()
    local -a _entries=() _sets=(_access)
    _evaluate_outcome=unknown _evaluate_detail=""
    case "${_type}" in
        directory|"regular file"|"regular empty file") ;;
        *) _evaluate_detail="a ${_type:-path of no type} does not take the project ACL"; return 0 ;;
    esac
    [[ "${_uid}" =~ ^[0-9]+$ && "${_gid}" =~ ^[0-9]+$ && "${_mode}" =~ ^[0-7]+$ ]] || {
        _evaluate_detail="its owner, group and mode could not be read"; return 0; }
    _evaluate_outcome=drift
    if [[ "${_uid}" != "${_operator_uid}" && "${_uid}" != "${_sandbox_uid}" ]]; then
        _evaluate_detail="owned by uid ${_uid}, neither the operator nor the sandbox account"
        return 0
    fi
    if (( (8#${_mode} & 8#077) == 0 )); then
        _evaluate_detail="owner-only (mode ${_mode}): the claim leaves a sealed path as it is"
        return 0
    fi
    local _acl_text="" _gaining_entry="" _owner_mask="" _default_mask="" _entry_search_status=2
    [[ "${_type}" == directory ]] && _default_mask=rwx
    if _ai_tools_project_permissions__read_capture "${_acl_file}" _acl_text \
            && ai_tools_project_permissions__get_owner_permissions _owner_mask "${_mode}"; then
        _entry_search_status=0
        ai_tools_project_permissions__find_entry_gaining_permissions _gaining_entry "${_acl_text}" "${_owner_mask}" \
            "${_default_mask}" "${_operator_uid}" "${_sandbox_uid}" "${_sandbox_gid}" "${_exempt_gid}" \
            || _entry_search_status=$?
    fi
    case "${_entry_search_status}" in
        0) _evaluate_detail="has a conflicting ACL entry ${_gaining_entry}: raising the ACL mask would give another account or group additional permissions"
           return 0 ;;
        1) ;;
        *) _evaluate_outcome=unknown _evaluate_detail="its ACL could not be read"
           return 0 ;;
    esac
    if [[ "${_gid}" != "${_sandbox_gid}" ]]; then
        _evaluate_detail="group ${_gid} is not the sandbox group"
        return 0
    fi
    if [[ "${_type}" == directory ]] && (( (8#${_mode} & 8#2000) == 0 )); then
        _evaluate_detail="the directory does not carry setgid"
        return 0
    fi
    if ! ai_tools_project_permissions__parse_acl "${_acl_file}" _access _default; then
        _evaluate_outcome=unknown _evaluate_detail="its ACL could not be read"
        return 0
    fi
    ai_tools_project_permissions__get_owner_permissions _need "${_mode}" || {
        _evaluate_outcome=unknown _evaluate_detail="its mode ${_mode} could not be read"; return 0; }
    if ! ai_tools_project_permissions__build_acl_specification _specification \
            "${_operator_uid}" "${_sandbox_gid}"; then
        _evaluate_outcome=unknown _evaluate_detail="no ACL specification for uid ${_operator_uid}"
        return 0
    fi
    if [[ "${_type}" == directory ]]; then
        _sets+=(_default)
        if (( ${#_default[@]} == 0 )); then
            _evaluate_detail="the directory has no default ACL"
            return 0
        fi
    fi
    IFS=, read -r -a _entries <<< "${_specification}"
    for _set in "${_sets[@]}"; do
        _set_need="${_need}"
        [[ "${_set}" == _default ]] && _set_need=rwx
        for _entry in "${_entries[@]}"; do
            _key="${_entry%:*}"
            if [[ "${_key}" == other: ]]; then
                ai_tools_project_permissions__get_effective_permissions _have "${_set}" other:
                [[ "${_have}" == --- ]] && continue
                _evaluate_detail="${_set#_}: other:: grants ${_have}, not ---"
                return 0
            fi
            if [[ "${_set}" == _access ]]; then _written="${_access[${_key}]:-}"
            else _written="${_default[${_key}]:-}"; fi
            if [[ "${_written}" != rwx ]]; then
                _evaluate_detail="${_set#_}: ${_key}: is written ${_written:-as no entry}, not rwx"
                return 0
            fi
            ai_tools_project_permissions__get_effective_permissions _have "${_set}" "${_key}"
            if [[ "${_have}" != "${_set_need}" ]]; then
                _evaluate_detail="${_set#_}: ${_key}: grants ${_have:-no entry} in effect, not ${_set_need}"
                return 0
            fi
        done
        if [[ "${_set}" == _default || "${_uid}" != "${_sandbox_uid}" ]]; then
            ai_tools_project_permissions__get_effective_permissions _have "${_set}" "user:${_sandbox_uid}"
            if [[ -n "${_have}" && "${_have}" != "${_set_need}" ]]; then
                _evaluate_detail="${_set#_}: user:${_sandbox_uid}: grants ${_have} in effect, not ${_set_need}, ahead of the group entry"
                return 0
            fi
        fi
    done
    _evaluate_outcome=match _evaluate_detail=""
}

# _AI_TOOLS_PROJECT_PERMISSIONS__PYTHON_TREE_READER  -- the Python each reader of a tree's ACLs runs ahead of its own
# body (ai_tools_project_permissions__find_paths_with_narrow_acl_entries,
# ai_tools_project_permissions__read_project_acl_records, ai_tools_project_permissions__read_tree_acl_records,
# ai_tools_project_permissions__read_directory_acl_records): `open_under_root` reaches a path from the project root one
# component at a time, each opened `O_PATH | O_NOFOLLOW` relative to the one before and every component but the last
# as a directory, so a directory on the way swapped for a symlink after the caller listed the path is not followed.
# A body that opens the last component for reading passes its own access flags, and that open does not follow a link
# either. `decode_acl` decodes the kernel's `system.posix_acl_*` value (a version-2 header, then 8-byte tag, permission
# and id entries, acl(5)), so a path is read as bytes and no tool's escaping of a name is parsed. A body that holds
# the path by an `O_PATH` descriptor, which does not need read permission, reads its ACL through `/proc/self/fd`.
# `decode_acl` raises ValueError for a value that is not a whole valid ACL, ahead of any reader's filter: a tag outside
# acl(5)'s six, a permission field outside `rwx`, a qualifier on an entry that takes none or none on one that does,
# an identity twice, a base entry missing, a named entry without a mask, and the header alone. The kernel writes every
# value it returns in that form, so a value outside it is not read as an ACL with or without another account's entry.
# `read_path_list` reads the NUL-separated list on stdin and exits 3 for one whose last path does not end in a NUL,
# since a list cut inside a path names a path that was not listed. `format_acl_text` renders the decoded access
# and default entries as `getfacl --omit-header --numeric --no-effective` prints them, the one rendering behind every
# ACL text a body writes, and `get_mode_entries` gives the three entries a path without an access ACL takes from its
# mode.
readonly _AI_TOOLS_PROJECT_PERMISSIONS__PYTHON_TREE_READER='
import errno, os, stat, struct, sys

ACL_UNDEFINED_ID = 0xFFFFFFFF
ACL_TAG_NAMES = {0x01: "user", 0x02: "user", 0x04: "group", 0x08: "group", 0x10: "mask", 0x20: "other"}

def open_under_root(project_root_fd, root, path, opened, last_component_flags=os.O_PATH):
    if not path.startswith(root + b"/"):
        raise ValueError("not under the project root")
    path_components = path[len(root) + 1:].split(b"/")
    if b"" in path_components or b"." in path_components or b".." in path_components:
        raise ValueError("not a plain path under the project root")
    fd = project_root_fd
    for part in path_components[:-1]:
        fd = os.open(part, os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
        opened.append(fd)
    fd = os.open(path_components[-1], last_component_flags | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
    opened.append(fd)
    return fd

def read_path_list():
    data = sys.stdin.buffer.read()
    if data and not data.endswith(b"\0"):
        sys.stderr.write("the path list ends inside a path\n")
        sys.exit(3)
    return data.split(b"\0")[:-1]

def decode_acl(data):
    if len(data) < 4 or (len(data) - 4) % 8 or struct.unpack_from("<I", data, 0)[0] != 2:
        raise ValueError("the ACL does not decode")
    entries = [struct.unpack_from("<HHI", data, offset) for offset in range(4, len(data), 8)]
    seen = set()
    for tag, perm, ident in entries:
        if tag not in ACL_TAG_NAMES:
            raise ValueError("the ACL holds an entry of an unknown tag")
        if perm & ~7:
            raise ValueError("the ACL holds a permission field outside rwx")
        named = tag in (0x02, 0x08)
        if named == (ident == ACL_UNDEFINED_ID):
            raise ValueError("the ACL holds an entry whose qualifier does not fit its tag")
        key = (tag, ident) if named else (tag, None)
        if key in seen:
            raise ValueError("the ACL holds an entry twice")
        seen.add(key)
    if not {(0x01, None), (0x04, None), (0x20, None)} <= seen:
        raise ValueError("the ACL lacks a base entry")
    if any(tag in (0x02, 0x08) for tag, perm, ident in entries) and (0x10, None) not in seen:
        raise ValueError("the ACL holds a named entry without a mask")
    return entries

def get_mode_entries(mode):
    return [(0x01, (mode >> 6) & 7, ACL_UNDEFINED_ID), (0x04, (mode >> 3) & 7, ACL_UNDEFINED_ID),
            (0x20, mode & 7, ACL_UNDEFINED_ID)]

def format_permissions(bits):
    return "".join(letter if bits & bit else "-" for letter, bit in (("r", 4), ("w", 2), ("x", 1)))

def format_acl_text(access, default):
    text = []
    for entries, prefix in ((access, ""), (default, "default:")):
        for tag, perm, ident in entries:
            qualifier = str(ident) if tag in (0x02, 0x08) else ""
            text.append("%s%s:%s:%s" % (prefix, ACL_TAG_NAMES[tag], qualifier, format_permissions(perm)))
    return "\n".join(text)
'

# ai_tools_project_permissions__find_paths_with_narrow_acl_entries <list-file> <work-dir> <root> <operator-uid>
# <sandbox-gid> <paths-array> <detail-var>  -- read the access ACL of each NUL-separated path in <list-file>, each one
# under the directory <root>, and fill <paths-array>, in list order, with the paths carrying a `user:<operator-uid>`
# or `group:<sandbox-gid>` entry written narrower than `rwx`: the entries a claim made before the owner-permissions mask
# wrote (`rw-` on a file without an execute bit), which a walk resets (cli.rule.md, ref-section-a9b2). <root> is opened
# once, and each path is reached from it and its ACL decoded through _AI_TOOLS_PROJECT_PERMISSIONS__PYTHON_TREE_READER;
# every fact the answer rests on is read from the final object, which is a hit only while it is a regular file held
# by <operator-uid> in <sandbox-gid> with a group or other bit: an owner-only file is the operator's seal,
# which the walk leaves alone, so listing one would put it on every re-claim. A path without an access ACL,
# on a filesystem without ACLs, or no longer present when it is opened is not a hit. The reader closes its output
# with an `end` record counting the hits before it and the paths it read, as the ACL records reader does. Returns 0
# when every path was read and the output is whole. Returns 1 with <detail-var> naming why -- a path outside <root>,
# a directory on its way that is no longer one (a symlink swapped in among them), a path that could not be opened
# or read, a read of the descriptor held that failed, an ACL that does not decode, a list whose last path does not end
# in a NUL, python3 failing, its output that could not be read, an output cut short or whose end record is absent
# or counts otherwise, an identity that is not a number -- and <paths-array> holding the hits read whole before it:
# an unread path is not one without the entries. `-I` as for the lstat reader.
ai_tools_project_permissions__find_paths_with_narrow_acl_entries() {
    local _list="$1" _work="$2" _root="$3" _operator_uid="$4" _sandbox_gid="$5" _status=0 _first="" _capture_detail=""
    local -i _listed_count
    local -n _narrow_paths="$6" _narrow_detail="$7"
    local -a _listed=()
    _narrow_paths=() _narrow_detail=""
    if [[ ! "${_operator_uid}" =~ ^[0-9]+$ || ! "${_sandbox_gid}" =~ ^[0-9]+$ ]]; then
        _narrow_detail="the operator or the sandbox group did not resolve to an id"
        return 1
    fi
    if ! mapfile -d '' -t _listed 2>/dev/null < "${_list}"; then
        _narrow_detail="the path list could not be read"
        return 1
    fi
    _listed_count="${#_listed[@]}"
    { /usr/bin/python3 -I -c "${_AI_TOOLS_PROJECT_PERMISSIONS__PYTHON_TREE_READER}"'
root, uid, gid = os.fsencode(sys.argv[1]).rstrip(b"/"), int(sys.argv[2]), int(sys.argv[3])
paths = read_path_list()
no_value = {errno.ENODATA, errno.EOPNOTSUPP}
unread = None
hits = 0
project_root_fd = os.open(root, os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
for path in paths:
    opened_component_fds = []
    try:
        try:
            fd = open_under_root(project_root_fd, root, path, opened_component_fds)
        except OSError as error:
            if error.errno == errno.ENOENT:
                continue
            raise
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != uid or st.st_gid != gid or not st.st_mode & 0o077:
            continue
        try:
            data = os.getxattr("/proc/self/fd/%d" % fd, "system.posix_acl_access")
        except OSError as error:
            if error.errno in no_value:
                continue
            raise
    except ValueError as error:
        unread = unread or "%s: %s" % (os.fsdecode(path), error)
        continue
    except OSError as error:
        # ENOTDIR on the way: a directory the listing named is now a symlink or a file. ENOENT past the open: the read
        # of the descriptor held failed, which is not a path that is gone.
        unread = unread or "%s: %s" % (os.fsdecode(path), errno.errorcode.get(error.errno, error.errno))
        continue
    finally:
        for opened_component_fd in opened_component_fds:
            os.close(opened_component_fd)
    try:
        entries = decode_acl(data)
    except ValueError as error:
        unread = unread or "%s: %s" % (os.fsdecode(path), error)
        continue
    for tag, perm, ident in entries:
        if ((tag == 0x02 and ident == uid) or (tag == 0x08 and ident == gid)) and perm & 7 != 7:
            sys.stdout.buffer.write(path + b"\0")
            hits += 1
            break
sys.stdout.buffer.write(b"end\0%d\0%d\0" % (hits, len(paths)))
if unread:
    sys.stderr.write(unread + "\n")
    sys.exit(4)
' "${_root}" "${_operator_uid}" "${_sandbox_gid}" < "${_list}" > "${_work}/narrow.out" 2> "${_work}/narrow.err"; } 2>/dev/null \
        || _status=$?
    if ! _ai_tools_project_permissions__read_narrow_capture "${_work}/narrow.out" "${_listed_count}" _narrow_paths \
            _capture_detail; then
        (( _status != 0 )) || _status=1
    fi
    (( _status == 0 )) && [[ -f "${_work}/narrow.err" && ! -s "${_work}/narrow.err" ]] && return 0
    IFS= read -r _first 2>/dev/null < "${_work}/narrow.err" || true
    if (( _status == 4 )); then
        _narrow_detail="an ACL could not be read: ${_first}"
    elif [[ -n "${_capture_detail}" && -z "${_first}" ]]; then
        _narrow_detail="${_capture_detail}"
    else
        _narrow_detail="the ACL reader exited ${_status}${_first:+: ${_first}}"
    fi
    return 1
}

# _ai_tools_project_permissions__read_narrow_capture <capture-file> <listed-count> <paths-array> <detail-var>  -- fill
# <paths-array> with the hits ai_tools_project_permissions__find_paths_with_narrow_acl_entries's reader wrote
# to <capture-file>, without its `end` record, and return 0 when the output is whole: every field complete, and the last
# three the `end` record counting the hits before it and <listed-count> paths. A hit is an absolute path, so the first
# `end` field opens the end record. Returns 1 with <detail-var> naming what is missing -- a capture that does not read,
# a field cut short, an `end` record absent or cut, or one whose counts differ -- and <paths-array> holding the whole
# hits ahead of it.
_ai_tools_project_permissions__read_narrow_capture() {
    local _file="$1" _listed_count="$2"
    local -i _end_index
    local -n _narrow_capture_paths="$3" _narrow_capture_detail="$4"
    _narrow_capture_paths=() _narrow_capture_detail=""
    _ai_tools_project_permissions__read_terminated_fields "${_file}" _narrow_capture_paths _narrow_capture_detail \
        || true
    for (( _end_index = 0; _end_index < ${#_narrow_capture_paths[@]}; _end_index++ )); do
        [[ "${_narrow_capture_paths[_end_index]}" != end ]] || break
    done
    if (( _end_index + 3 == ${#_narrow_capture_paths[@]} )); then
        if [[ -z "${_narrow_capture_detail}" && ( "${_narrow_capture_paths[_end_index+1]}" != "${_end_index}" \
                || "${_narrow_capture_paths[_end_index+2]}" != "${_listed_count}" ) ]]; then
            _narrow_capture_detail="the ACL reader's end record counts ${_narrow_capture_paths[_end_index+1]} hit(s) of ${_narrow_capture_paths[_end_index+2]} path(s), not ${_end_index} of ${_listed_count}"
        fi
    elif [[ -z "${_narrow_capture_detail}" ]]; then
        _narrow_capture_detail="the ACL reader's output ends without its end record"
    fi
    _narrow_capture_paths=("${_narrow_capture_paths[@]:0:_end_index}")
    [[ -z "${_narrow_capture_detail}" ]]
}

# _AI_TOOLS_PROJECT_PERMISSIONS__PYTHON_ACL_RECORDS  -- the body ai_tools_project_permissions__read_project_acl_records
# and ai_tools_project_permissions__read_tree_acl_records run after _AI_TOOLS_PROJECT_PERMISSIONS__PYTHON_TREE_READER,
# with the root, the operator's uid, the sandbox account's uid, the sandbox group's gid and the selection (`claim`
# or `every`) as its arguments and the NUL-separated list on stdin. It writes six NUL-terminated fields per record
# and closes the stream with an `end` record counting the records before it and the paths it read, so a stream cut short
# is not read as a complete one; it exits 4 after naming the first path it did not read. A program of its own, so a test
# runs it with a call replaced.
readonly _AI_TOOLS_PROJECT_PERMISSIONS__PYTHON_ACL_RECORDS='
root = os.fsencode(sys.argv[1]).rstrip(b"/")
uid, sandbox_uid, gid = int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4])
if sys.argv[5] not in ("claim", "every"):
    raise SystemExit("the selection is not one the reader takes")
select_every = sys.argv[5] == "every"
paths = read_path_list()
no_value = {errno.ENODATA, errno.EOPNOTSUPP}
unread = None
records = 0

class DescriptorReadError(Exception):
    pass

def names_other_account(entries):
    return any((tag == 0x02 and ident not in (uid, sandbox_uid)) or (tag == 0x08 and ident != gid)
               for tag, perm, ident in entries)

def read_value(fd, name):
    try:
        return os.getxattr("/proc/self/fd/%d" % fd, name)
    except OSError as error:
        if error.errno in no_value:
            return None
        raise DescriptorReadError(errno.errorcode.get(error.errno, str(error.errno)))

def emit(*fields):
    global records
    sys.stdout.buffer.write(b"".join(field + b"\0" for field in fields))
    records += 1

project_root_fd = os.open(root, os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
for path in paths:
    opened_component_fds = []
    path_type = b""
    group = b""
    try:
        if path == root:
            fd = project_root_fd
        else:
            try:
                fd = open_under_root(project_root_fd, root, path, opened_component_fds)
            except OSError as error:
                if error.errno == errno.ENOENT:
                    continue
                raise
        st = os.fstat(fd)
        if not (stat.S_ISREG(st.st_mode) or stat.S_ISDIR(st.st_mode)):
            continue
        path_type = b"d" if stat.S_ISDIR(st.st_mode) else b"f"
        mode = format(st.st_mode & 0o7777, "o").encode()
        group = b"%d" % st.st_gid
        if not select_every and (st.st_uid not in (uid, sandbox_uid) or not st.st_mode & 0o077):
            if path == root:
                emit(b"skip", path, path_type, mode, group,
                     b"owner" if st.st_uid not in (uid, sandbox_uid) else b"owner-only")
            continue
        access_value = read_value(fd, "system.posix_acl_access")
        default_value = read_value(fd, "system.posix_acl_default") if path_type == b"d" else None
        if access_value is None:
            access = get_mode_entries(st.st_mode)
        else:
            access = decode_acl(access_value)
        default = decode_acl(default_value) if default_value is not None else []
        if not select_every and path != root and not names_other_account(access) and not names_other_account(default):
            continue
        text = format_acl_text(access, default)
    except (ValueError, DescriptorReadError) as error:
        unread = unread or "%s: %s" % (os.fsdecode(path), error)
        emit(b"unread", path, path_type, b"", group, str(error).encode())
        continue
    except OSError as error:
        reason = errno.errorcode.get(error.errno, str(error.errno))
        unread = unread or "%s: %s" % (os.fsdecode(path), reason)
        emit(b"unread", path, path_type, b"", group, reason.encode())
        continue
    finally:
        for opened_component_fd in opened_component_fds:
            os.close(opened_component_fd)
    emit(b"acl", path, path_type, mode, group, text.encode())
sys.stdout.buffer.write(b"end\0%d\0%d\0\0\0\0" % (records, len(paths)))
if unread:
    sys.stderr.write(unread + "\n")
    sys.exit(4)
'

# ai_tools_project_permissions__read_project_acl_records <list-file> <work-dir> <root> <operator-uid> <sandbox-uid>
# <sandbox-gid> <records-array> <detail-var>  -- read the ACL of each NUL-separated path in <list-file>, <root> itself
# or a path under it, for the claim's scan of the paths its walk would give another account's masked entry effect on
# (ai_tools_project_permissions__find_entry_gaining_permissions decides each). Each path is reached and its ACL decoded
# through _AI_TOOLS_PROJECT_PERMISSIONS__PYTHON_TREE_READER, and every fact is read from the final object: a directory
# or a regular file held by <operator-uid> or <sandbox-uid>, with a group or other bit, in any group -- the paths
# ai-tools-setfacl's walk writes. Fills <records-array>, in list order, with six fields per record:
#   * `acl`, the path, `d` or `f`, its octal mode as `stat -c %a` prints it, its owning group's id, and its ACL as
#     `getfacl --omit-header --numeric --no-effective` prints it, for a path whose access or default ACL holds a named
#     entry for a user other than the two ids or a group other than <sandbox-gid>, and for <root> whatever it holds;
#     a path without an access ACL takes the three entries its mode holds;
#   * `skip`, <root>, its type, its mode, its group's id, and `owner` or `owner-only`, for a root the walk does not
#     write, so the root always takes a record that says why;
#   * `unread`, the path, its type and its group's id where they were read, an empty mode, and why: a path that did not
#     open (a directory on its way that is no longer one among them), a read of the descriptor held that failed, an ACL
#     that does not decode as a whole valid ACL.
# The type, the mode and the group come from one fstat of the object the ACL is read from.
# A path that is gone when it is opened, one without an ACL value, and one on a filesystem without ACLs is not a record,
# and neither is a path under <root> the walk does not write. Returns 0 when every path was read and the stream is
# whole (_ai_tools_project_permissions__read_record_capture), and 1 with <detail-var> naming the first path
# that was not, or why the reader did not finish (python3 failing, <root> not opening, an id that is not a number,
# a list whose last path does not end in a NUL, a stream cut short), with the whole records read before it kept.
ai_tools_project_permissions__read_project_acl_records() {
    _ai_tools_project_permissions__read_acl_records claim "$@"
}

# ai_tools_project_permissions__read_tree_acl_records <list-file> <work-dir> <root> <records-array> <detail-var>  --
# the reading ai_tools_project_permissions__read_project_acl_records makes, with every listed directory and regular file
# taking an `acl` or an `unread` record whatever its owner, its mode and its entries: the selection clone opening reads,
# since every path of a private clone is owner-only and the opening writes each one. Returns as that function does.
ai_tools_project_permissions__read_tree_acl_records() {
    _ai_tools_project_permissions__read_acl_records every "$1" "$2" "$3" 0 0 0 "$4" "$5"
}

# _ai_tools_project_permissions__read_acl_records <claim|every> <list-file> <work-dir> <root> <operator-uid>
# <sandbox-uid> <sandbox-gid> <records-array> <detail-var>  -- the reading both public readers make, under
# the selection the first argument names.
_ai_tools_project_permissions__read_acl_records() {
    local _selection="$1"
    shift
    local _list="$1" _work="$2" _root="$3" _operator_uid="$4" _sandbox_uid="$5" _sandbox_gid="$6" _status=0 _first=""
    local _capture_detail="" _listed_count=0
    local -n _acl_records="$7" _acl_records_detail="$8"
    local -a _listed=()
    _acl_records=() _acl_records_detail=""
    if [[ ! "${_operator_uid}" =~ ^[0-9]+$ || ! "${_sandbox_uid}" =~ ^[0-9]+$ || ! "${_sandbox_gid}" =~ ^[0-9]+$ ]]; then
        _acl_records_detail="the operator, the sandbox account or its group did not resolve to an id"
        return 1
    fi
    if ! mapfile -d '' -t _listed 2>/dev/null < "${_list}"; then
        _acl_records_detail="the path list could not be read"
        return 1
    fi
    _listed_count="${#_listed[@]}"
    { /usr/bin/python3 -I -c "${_AI_TOOLS_PROJECT_PERMISSIONS__PYTHON_TREE_READER}${_AI_TOOLS_PROJECT_PERMISSIONS__PYTHON_ACL_RECORDS}" \
        "${_root}" "${_operator_uid}" "${_sandbox_uid}" "${_sandbox_gid}" "${_selection}" < "${_list}" \
        > "${_work}/masked.out" 2> "${_work}/masked.err"; } 2>/dev/null || _status=$?
    if ! _ai_tools_project_permissions__read_record_capture "${_work}/masked.out" "${_listed_count}" _acl_records \
            _capture_detail; then
        (( _status != 0 )) || _status=1
    fi
    (( _status == 0 )) && [[ -f "${_work}/masked.err" && ! -s "${_work}/masked.err" ]] && return 0
    IFS= read -r _first 2>/dev/null < "${_work}/masked.err" || true
    if (( _status == 4 )); then
        _acl_records_detail="an ACL could not be read: ${_first}"
    elif [[ -n "${_capture_detail}" && -z "${_first}" ]]; then
        _acl_records_detail="${_capture_detail}"
    else
        _acl_records_detail="the ACL reader exited ${_status}${_first:+: ${_first}}"
    fi
    return 1
}

# _AI_TOOLS_PROJECT_PERMISSIONS__PYTHON_DIRECTORY_ANSWERS  -- the body
# ai_tools_project_permissions__read_directory_acl_records runs after _AI_TOOLS_PROJECT_PERMISSIONS__PYTHON_TREE_READER,
# with the root as its argument, the requests on stdin and the answers on stdout. A program of its own, so a test runs
# it with a call replaced.
readonly _AI_TOOLS_PROJECT_PERMISSIONS__PYTHON_DIRECTORY_ANSWERS='
ACL_TEXT_LIMIT = 4096
READ_DIRECTORY = os.O_RDONLY | os.O_DIRECTORY
root = os.fsencode(sys.argv[1]).rstrip(b"/")

def read_acl_value(fd, name):
    try:
        return os.getxattr(fd, name)
    except OSError as error:
        if error.errno in (errno.ENODATA, errno.EOPNOTSUPP):
            return None
        raise

def read_directory_fields(path, opened):
    if path == root:
        fd = os.open(root, READ_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        opened.append(fd)
    else:
        fd = open_under_root(project_root_fd, root, path, opened, READ_DIRECTORY)
    st = os.fstat(fd)
    access_value = read_acl_value(fd, "system.posix_acl_access")
    default_value = read_acl_value(fd, "system.posix_acl_default")
    access = decode_acl(access_value) if access_value is not None else get_mode_entries(st.st_mode)
    default = decode_acl(default_value) if default_value is not None else []
    text = format_acl_text(access, default)
    if len(text) > ACL_TEXT_LIMIT:
        raise ValueError("the ACL text is longer than %d characters" % ACL_TEXT_LIMIT)
    if os.readlink(b"/proc/self/fd/%d" % fd) != path:
        raise ValueError("the kernel names another path for the directory opened")
    return [b"d", b"%o" % stat.S_IMODE(st.st_mode), b"%d" % st.st_uid, b"%d" % st.st_gid, text.encode()]

def answer(path):
    opened = []
    try:
        fields = [b"acl", path] + read_directory_fields(path, opened)
    except (ValueError, OSError) as error:
        reason = errno.errorcode.get(error.errno, str(error.errno)) if isinstance(error, OSError) else str(error)
        fields = [b"unread", path, b"", b"", b"", b"", reason.encode()]
    finally:
        for fd in opened:
            os.close(fd)
    sys.stdout.buffer.write(b"".join(field + b"\0" for field in fields))
    sys.stdout.buffer.flush()

project_root_fd = os.open(root, os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
pending = b""
while True:
    data = os.read(0, 65536)
    if not data:
        break
    *requests, pending = (pending + data).split(b"\0")
    for request in requests:
        answer(request)
'

# ai_tools_project_permissions__read_directory_acl_records <root>  -- replace the calling shell with a reader
# that answers for one directory at a time: it reads NUL-terminated absolute paths on stdin, <root> itself or a path
# under it, and writes exactly one record on stdout for each, flushed ahead of its read of the next, until stdin ends.
# A caller runs it in a coprocess or a subshell, and that process is then the reader. A record is seven NUL-terminated
# fields:
#   * `acl`, the path as asked, `d`, its octal mode as `stat -c %a` prints it, its owner's id, its owning group's id,
#     and its ACL as `getfacl --omit-header --numeric --no-effective` prints it, the default entries among them,
#     where a directory without an access ACL takes the three entries its mode holds;
#   * `unread`, the path as asked, four empty fields, and why: a path that is gone, one outside <root> or not plain,
#     one through or at a link, an object that is not a directory, an open or a read that failed, a directory the kernel
#     names otherwise than the path asked, an ACL that does not decode, an ACL text longer than 4096 characters.
# The directory is reached as _AI_TOOLS_PROJECT_PERMISSIONS__PYTHON_TREE_READER reaches a path and then opened
# for reading, since an `O_PATH` open succeeds on a directory the caller's own pin could not open, and every fact is
# read from that one descriptor. The kernel's name for it is held equal to the path, the test
# ai_tools_safe_paths__is_pinned_fd_at_path makes, once those facts are read, so a directory, an ancestor or a root
# renamed before then is not answered for under its former path. The reader closes each request's descriptors ahead
# of its answer and releases a path at its next read of stdin. It ends non-zero ahead of its first answer where <root>
# does not open or python3 does not run, and at the end of stdin it exits 0, a request without its NUL left
# without an answer. `-I` as for the lstat reader.
ai_tools_project_permissions__read_directory_acl_records() {
    exec /usr/bin/python3 -I -c \
        "${_AI_TOOLS_PROJECT_PERMISSIONS__PYTHON_TREE_READER}${_AI_TOOLS_PROJECT_PERMISSIONS__PYTHON_DIRECTORY_ANSWERS}" "$1"
}

# _ai_tools_project_permissions__read_terminated_fields <capture-file> <fields-array> <detail-var>  -- fill
# <fields-array> with the NUL-terminated fields an ACL reader wrote to <capture-file>, and return 0 when the capture
# reads and its last field ends in a NUL. Returns 1 with <detail-var> naming why -- a capture that does not read,
# with <fields-array> empty, or one that ends inside a field, whose cut field is left out of <fields-array>.
_ai_tools_project_permissions__read_terminated_fields() {
    local _file="$1" _last_byte=""
    local -n _terminated_fields="$2" _terminated_detail="$3"
    _terminated_fields=() _terminated_detail=""
    if ! mapfile -d '' -t _terminated_fields 2>/dev/null < "${_file}" \
            || ! _last_byte="$(tail -c 1 -- "${_file}" 2>/dev/null | od -An -tx1 2>/dev/null)"; then
        _terminated_fields=()
        _terminated_detail="the ACL reader's output could not be read"
        return 1
    fi
    [[ -n "${_last_byte}" && "${_last_byte//[[:space:]]/}" != 00 ]] || return 0
    _terminated_fields=("${_terminated_fields[@]:0:${#_terminated_fields[@]}-1}")
    _terminated_detail="the ACL reader's output ends inside a field"
    return 1
}

# _ai_tools_project_permissions__read_record_capture <capture-file> <listed-count> <records-array> <detail-var>  -- fill
# <records-array> with the six-field records the ACL records reader wrote to <capture-file>, without its `end` record,
# and return 0 when the stream is whole: every record complete, and the last one the `end` record counting the records
# before it and <listed-count> paths. Returns 1 with <detail-var> naming what is missing -- a capture
# that does not read, a record cut short, a field cut short among them, an `end` record absent, or one whose counts
# differ -- and <records-array> holding the complete records ahead of the cut.
_ai_tools_project_permissions__read_record_capture() {
    local _file="$1" _listed_count="$2" _count _last _counted_records _counted_paths
    local -n _capture_records="$3" _capture_detail_out="$4"
    _capture_records=() _capture_detail_out=""
    if ! _ai_tools_project_permissions__read_terminated_fields "${_file}" _capture_records _capture_detail_out; then
        (( ${#_capture_records[@]} )) || return 1
        _capture_detail_out="the ACL reader's output ends inside a record"
    fi
    _count="${#_capture_records[@]}"
    if (( _count % 6 )); then
        _capture_records=("${_capture_records[@]:0:$(( _count / 6 * 6 ))}")
        _count="${#_capture_records[@]}"
        _capture_detail_out="the ACL reader's output ends inside a record"
    fi
    _last=$(( _count - 6 ))
    if (( _count >= 6 )) && [[ "${_capture_records[_last]}" == end ]]; then
        _counted_records="${_capture_records[_last+1]}" _counted_paths="${_capture_records[_last+2]}"
        _capture_records=("${_capture_records[@]:0:_last}")
        if [[ -z "${_capture_detail_out}" && "${_counted_records}" == "$(( _last / 6 ))" \
                && "${_counted_paths}" == "${_listed_count}" ]]; then
            return 0
        fi
        [[ -n "${_capture_detail_out}" ]] \
            || _capture_detail_out="the ACL reader's end record counts ${_counted_records} record(s) of ${_counted_paths} path(s), not $(( _last / 6 )) of ${_listed_count}"
        return 1
    fi
    [[ -n "${_capture_detail_out}" ]] || _capture_detail_out="the ACL reader's output ends without its end record"
    return 1
}
