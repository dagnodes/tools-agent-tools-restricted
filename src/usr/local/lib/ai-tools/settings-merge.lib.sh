#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# /usr/local/lib/ai-tools/settings-merge.lib.sh
# The merge that carries this version's hook declarations into an agent's settings.json when an upgrade keeps the file,
# the read-only check for the ask entries such a file lacks, and the jq gate every JSON path of the reconciliation
# passes first. Sourced by install.sh, `atr admin system post-upgrade` and the agent package's typesafe trigger, all
# as root at install time; kept out of conf.lib.sh, which every session launch and every root helper sources
# and which does not need jq. What the merge adds, removes and leaves as written is in claude-settings.rule.md.
#
# conf.lib.sh is a hard dependency: it holds the dated sidecars (the .bak kept before a merge replaces the file,
# the .shipped baseline left when a merge cannot run) and the report this file writes through. A load failure returns
# non-zero before any function here is defined, so a caller's `source ... && declare -F ...` guard falls back to its
# unmerged path rather than merging without a backup.

# Include guard: this file's readonly jq programs would abort a `set -e` shell sourcing it twice. An if-statement, not
# `[[ ]] && return`, which returns 1 for an unset guard and trips the sourcing shell's `set -e`.
if [[ -n "${_AI_TOOLS_SETTINGS_MERGE__LOADED:-}" ]]; then
    return 0
fi

# _ai_tools_settings_merge__warn [code] <message...> : the load refusal's report, on stderr, in the leading-code form
#   msg.lib.sh states. Defined here rather than taken from conf.lib.sh, since it reports that library failing to load.
_ai_tools_settings_merge__warn() {
    if [[ "${1-}" =~ ^MSG-[A-Z][0-9][A-Z][0-9]$ ]]; then printf '%s\n' "$1" >&2; shift; fi
    printf 'ai-tools: %s\n' "$*" >&2
    return 0
}

# shellcheck source=SCRIPTDIR/conf.lib.sh
if ! source "${BASH_SOURCE[0]%/*}/conf.lib.sh" 2>/dev/null \
        || ! declare -F ai_tools_conf__write_backup >/dev/null 2>&1 \
        || ! declare -F ai_tools_conf__ensure_reference >/dev/null 2>&1; then
    _ai_tools_settings_merge__warn MSG-U9Y9 \
        "settings-merge.lib.sh: conf.lib.sh missing or incomplete -- hook declarations not merged"
    return 1
fi
readonly _AI_TOOLS_SETTINGS_MERGE__LOADED=1

# ai_tools_settings_merge__require_jq : succeed when jq is callable. jq is a package dependency, so its absence is
#   a broken install rather than a host variation -- this reports and fails instead of degrading, and each JSON path
#   gates on it. Not checked when this library is sourced: install.sh and ai-tools-admin source it at startup,
#   and a missing jq costs the JSON step alone, not the install or the post-upgrade pass around it.
ai_tools_settings_merge__require_jq() {
    command -v jq >/dev/null 2>&1 && return 0
    ai_tools_conf__warn MSG-F9W4 "jq not found -- it is a package dependency; reinstall ai-tools-base"
    return 1
}

# ── JSON hook declarations ───────────────────────────────────────────────────────────────────
# An agent's settings file is kept across an upgrade, because it carries host tuning a reset would revert. Its HOOK
# DECLARATIONS are not tuning though: they are control plane that merges additively and that no lower-precedence layer
# may remove, so a version that ships a new hook has to get that declaration into a kept file or the hook it installed
# never runs.
#
# The merge adds only declarations the file lacks and leaves every other key -- the permission arrays it was kept
# for, an operator's own hook -- as written. It also removes a SHIPPED command declared more than once under the same
# event and matcher, keeping the first: Claude Code runs every declaration, so a repeat runs that hook twice per call,
# and a file carrying one is repaired on its next merge. Reporting is the caller's: this sets what happened and returns
# how it went, so the same decision can be rendered by an installer, a test, or a future agent's tooling without
# the wording living here.

# The shipped hook commands a deployed file does not declare, as "<event>\0<command>\0" per shipped declaration
# (_ai_tools_settings_merge__read_hook_fields reads them), so a command holding a tab or a line feed is one value.
# The command binds to $command before the membership test: inside index(), `.` is that function's own input --
# the $have array -- so an unbound form asks whether the array contains itself and does not report a gap wherever
# the event already declares a hook.
# shellcheck disable=SC2016  # jq variables, bound by `--slurpfile` and jq's own `as`
readonly _AI_TOOLS_SETTINGS_MERGE__HOOKS_MISSING_FILTER='
    . as $cur
    | ($shipped[0].hooks // {}) | to_entries[] as $event
    | ([ (($cur.hooks // {})[$event.key] // [])[] | (.hooks // [])[] | .command ]) as $have
    | $event.value[] | (.hooks // [])[] | .command as $command
    | select(($have | index($command)) == null)
    | "\($event.key)\u0000\($command)\u0000"'

# dedupe_event($cmds): one event's matcher groups with every repeat of a command in $cmds under the same matcher
# dropped, the first occurrence in file order kept, and a group the drop empties removed; {groups, removed}
# with the dropped commands in `removed`. A command outside $cmds -- an operator's own hook -- is never dropped. Defined
# once and shared by the report and the merge, so what is reported is what is removed.
# shellcheck disable=SC2016  # jq variables, bound by jq's own `as`
readonly _AI_TOOLS_SETTINGS_MERGE__HOOKS_DEDUPE_DEFINITION='
    def dedupe_event($cmds):
        reduce (.[]) as $group ({seen: {}, groups: [], removed: []};
            (($group.matcher // "") | tostring) as $matcher
            | if ($group | has("hooks") | not) then .groups += [$group]
              else
                (reduce ($group.hooks[]) as $hook ({seen: .seen, keep: [], removed: .removed};
                    ($hook.command // null) as $command
                    | ($matcher + "\u0000" + ($command | tostring)) as $key
                    | if $command != null and ($cmds | any(. == $command)) and (.seen[$key] // false)
                      then .removed += [$command]
                      else .keep += [$hook] | .seen[$key] = true
                      end)) as $walk
                | .seen = $walk.seen | .removed = $walk.removed
                | if ($walk.keep | length) == 0 and ($group.hooks | length) > 0 then .
                  else .groups += [$group + {hooks: $walk.keep}] end
              end);'

# The shipped hook commands a deployed file declares more than once under one event and matcher,
# as "<event>\0<command>\0" per repeat the merge removes, so a command declared three times under one matcher is two
# entries.
# shellcheck disable=SC2016  # jq variables, bound by `--slurpfile` and jq's own `as`
readonly _AI_TOOLS_SETTINGS_MERGE__HOOKS_DUPLICATE_FILTER="${_AI_TOOLS_SETTINGS_MERGE__HOOKS_DEDUPE_DEFINITION}"'
    . as $cur
    | ($shipped[0].hooks // {}) | to_entries[] as $event
    | [ $event.value[] | (.hooks // [])[] | .command ] as $cmds
    | ((($cur.hooks // {})[$event.key] // []) | dedupe_event($cmds)).removed[]
    | "\($event.key)\u0000\(.)\u0000"'

# Append, under each shipped group's matcher, only that group's commands the event does not declare, so a command
# already declared elsewhere in the event is not declared again; then drop the repeats dedupe_event finds.
# shellcheck disable=SC2016  # jq variables, as in the report programs
readonly _AI_TOOLS_SETTINGS_MERGE__HOOKS_MERGE_FILTER="${_AI_TOOLS_SETTINGS_MERGE__HOOKS_DEDUPE_DEFINITION}"'
    ($shipped[0].hooks // {}) as $ship
    | reduce ($ship | to_entries[]) as $event (
        .;
        reduce ($event.value[]) as $group (
            .;
            ([ ((.hooks // {})[$event.key] // [])[] | (.hooks // [])[] | .command ]) as $have
            | [ ($group.hooks // [])[] | select(.command as $command | ($have | any(. == $command)) | not) ] as $absent
            | if ($absent | length) == 0 then .
              else .hooks[$event.key] = ((.hooks[$event.key] // []) + [$group + {hooks: $absent}])
              end
          )
        | [ $event.value[] | (.hooks // [])[] | .command ] as $cmds
        | if (.hooks // {})[$event.key] == null then .
          else .hooks[$event.key] = (.hooks[$event.key] | dedupe_event($cmds)).groups end
      )'

# _ai_tools_settings_merge__read_hook_fields <width> <filter> <deployed> <shipped> <array-name>... : run <filter>
#   over <deployed> with <shipped> bound, read its NUL-terminated fields <width> at a time into the <width> named
#   arrays, one value per declaration in each, and return 0; return 1, each array empty, where jq failed or printed
#   a field count that is not a multiple of <width>. jq's own status is read as the last field, so a failed run is not
#   read as an empty one.
_ai_tools_settings_merge__read_hook_fields() {
    local _hook_fields_width="$1" _hook_fields_filter="$2" _hook_fields_deployed="$3" _hook_fields_shipped="$4"
    local _hook_fields_index _hook_fields_position _hook_fields_name _hook_fields_status
    shift 4
    local -a _hook_fields_values=()
    for _hook_fields_name in "$@"; do _ai_tools_settings_merge__set_values "${_hook_fields_name}"; done
    # The status is printed from the `if`, which a caller's errexit does not end the substitution at.
    mapfile -d '' -t _hook_fields_values < <(
        if jq -j --slurpfile shipped "${_hook_fields_shipped}" "${_hook_fields_filter}" "${_hook_fields_deployed}" 2>/dev/null
        then printf '0\0'; else printf '%s\0' "$?"; fi)
    (( ${#_hook_fields_values[@]} > 0 )) || return 1
    _hook_fields_status="${_hook_fields_values[-1]}"
    unset '_hook_fields_values[-1]'
    [[ "${_hook_fields_status}" == 0 ]] || return 1
    (( ${#_hook_fields_values[@]} % _hook_fields_width == 0 )) || return 1
    for (( _hook_fields_index = 0; _hook_fields_index < ${#_hook_fields_values[@]}; _hook_fields_index++ )); do
        _hook_fields_position=$(( _hook_fields_index % _hook_fields_width + 1 ))
        _ai_tools_settings_merge__append_value "${!_hook_fields_position}" "${_hook_fields_values[_hook_fields_index]}"
    done
}

# _ai_tools_settings_merge__set_values <array-name> [<value>...] : set the named array to the values.
_ai_tools_settings_merge__set_values() {
    local -n _set_values_out="$1"
    shift
    _set_values_out=("$@")
}

# _ai_tools_settings_merge__append_value <array-name> <value> : append <value> to the named array.
_ai_tools_settings_merge__append_value() {
    local -n _append_value_out="$1"
    _append_value_out+=("$2")
}

# ai_tools_settings_merge__merge_hook_declarations <deployed> <shipped> : merge the shipped hook declarations
#   into <deployed>.
#     returns 0  merged      ai_tools_settings_merge__added holds "<event>: <command>" per addition, for display,
#                            and AI_TOOLS_SETTINGS_MERGE__ADDED_EVENTS and AI_TOOLS_SETTINGS_MERGE__ADDED_COMMANDS
#                            the event and the command of each as two values; ai_tools_settings_merge__removed,
#                            AI_TOOLS_SETTINGS_MERGE__REMOVED_EVENTS and AI_TOOLS_SETTINGS_MERGE__REMOVED_COMMANDS
#                            the same per duplicate removed;
#                            ai_tools_settings_merge__backup the copy of what the operator had
#     returns 1  no change   the file declares everything shipped, each once; no write happens
#     returns 2  refused     the file is byte-identical and ai_tools_settings_merge__reference holds
#                            the baseline dropped for a hand merge (empty if even that failed), with
#                            AI_TOOLS_SETTINGS_MERGE__REFERENCE_STATUS the status
#                            ai_tools_conf__ensure_reference returned (2: the clock is behind, no write), and
#                            AI_TOOLS_SETTINGS_MERGE__BACKUP_STATUS other than 0 where the backup was not written;
#                            ai_tools_settings_merge__reason says which check refused
#   The deployed file is never opened for writing: the merge is built in a temporary file and
#   validated as JSON before an atomic rename, so a failure at any point leaves the original.
ai_tools_settings_merge__merge_hook_declarations() {
    local deployed="$1" shipped="$2" tmp="" index
    local -a missing_events=() missing_commands=() duplicate_events=() duplicate_commands=()
    ai_tools_settings_merge__added=()
    ai_tools_settings_merge__removed=()
    AI_TOOLS_SETTINGS_MERGE__ADDED_EVENTS=()
    AI_TOOLS_SETTINGS_MERGE__ADDED_COMMANDS=()
    AI_TOOLS_SETTINGS_MERGE__REMOVED_EVENTS=()
    AI_TOOLS_SETTINGS_MERGE__REMOVED_COMMANDS=()
    ai_tools_settings_merge__backup=""
    ai_tools_settings_merge__reference=""
    AI_TOOLS_SETTINGS_MERGE__REFERENCE_STATUS=0
    AI_TOOLS_SETTINGS_MERGE__BACKUP_STATUS=0
    ai_tools_settings_merge__reason=""

    _refuse() {
        ai_tools_settings_merge__reason="$1"
        # shellcheck disable=SC2034  # read by install.sh
        ai_tools_settings_merge__reference="$(ai_tools_conf__ensure_reference "${deployed}" "${shipped}")" \
            || AI_TOOLS_SETTINGS_MERGE__REFERENCE_STATUS=$?
        return 2
    }

    # shellcheck disable=SC2034  # read by install.sh and ai-tools-admin.sh
    [[ -f "${deployed}" && -f "${shipped}" ]] || { ai_tools_settings_merge__reason="missing file"; return 2; }
    ai_tools_settings_merge__require_jq || { _refuse "jq is not installed"; return 2; }
    jq -e . "${deployed}" >/dev/null 2>&1 || { _refuse "the deployed file is not valid JSON"; return 2; }

    _ai_tools_settings_merge__read_hook_fields 2 "${_AI_TOOLS_SETTINGS_MERGE__HOOKS_MISSING_FILTER}" "${deployed}" \
        "${shipped}" missing_events missing_commands \
        || { _refuse "the deployed file's hook declarations could not be read"; return 2; }
    _ai_tools_settings_merge__read_hook_fields 2 "${_AI_TOOLS_SETTINGS_MERGE__HOOKS_DUPLICATE_FILTER}" "${deployed}" \
        "${shipped}" duplicate_events duplicate_commands \
        || { _refuse "the deployed file's hook declarations could not be read"; return 2; }
    (( ${#missing_events[@]} > 0 || ${#duplicate_events[@]} > 0 )) || return 1

    tmp="$(mktemp "${deployed}.XXXXXX" 2>/dev/null)" || { _refuse "no temporary file could be created"; return 2; }
    if ! jq --slurpfile shipped "${shipped}" \
            "${_AI_TOOLS_SETTINGS_MERGE__HOOKS_MERGE_FILTER}" "${deployed}" > "${tmp}" 2>/dev/null \
            || ! jq -e . "${tmp}" >/dev/null 2>&1; then
        rm -f "${tmp}"
        _refuse "the merged result was not valid JSON"
        return 2
    fi

    # Keep what the operator had before replacing it: this is the only copy that restores host tuning if a merge is
    # valid JSON yet wrong, which the JSON check cannot catch, so a merge whose backup was not written does not run.
    # shellcheck disable=SC2034  # read by install.sh and ai-tools-admin.sh
    ai_tools_settings_merge__backup="$(ai_tools_conf__write_backup "${deployed}")" \
        || AI_TOOLS_SETTINGS_MERGE__BACKUP_STATUS=$?
    if (( AI_TOOLS_SETTINGS_MERGE__BACKUP_STATUS != 0 )); then
        rm -f "${tmp}"
        _refuse "no backup of the file could be written"
        return 2
    fi
    ai_tools_conf__match_permissions "${tmp}" "${deployed}"
    mv -f "${tmp}" "${deployed}" || { rm -f "${tmp}"; _refuse "the merged file could not be moved into place"; return 2; }

    for index in "${!missing_events[@]}"; do
        ai_tools_settings_merge__added+=("${missing_events[index]}: ${missing_commands[index]}")
    done
    for index in "${!duplicate_events[@]}"; do
        ai_tools_settings_merge__removed+=("${duplicate_events[index]}: ${duplicate_commands[index]}")
    done
    # shellcheck disable=SC2034  # read by install.sh and ai-tools-admin.sh
    AI_TOOLS_SETTINGS_MERGE__ADDED_EVENTS=("${missing_events[@]+"${missing_events[@]}"}")
    # shellcheck disable=SC2034  # read by install.sh and ai-tools-admin.sh
    AI_TOOLS_SETTINGS_MERGE__ADDED_COMMANDS=("${missing_commands[@]+"${missing_commands[@]}"}")
    # shellcheck disable=SC2034  # read by install.sh and ai-tools-admin.sh
    AI_TOOLS_SETTINGS_MERGE__REMOVED_EVENTS=("${duplicate_events[@]+"${duplicate_events[@]}"}")
    # shellcheck disable=SC2034  # read by install.sh and ai-tools-admin.sh
    AI_TOOLS_SETTINGS_MERGE__REMOVED_COMMANDS=("${duplicate_commands[@]+"${duplicate_commands[@]}"}")
    return 0
}

# A shipped hook declaration the deployed file holds otherwise, as "<event>\0<command>\0<detail>\0" per event
# and command: the file declares the command under the event, and no declaration of it there carries the shipped matcher
# and every attribute the shipped hook carries at the shipped value. The detail names each shipped declaration that does
# not match, by its matcher, with the attributes that differ -- `matcher` among them where the file holds the command
# under no declaration of that matcher, compared then with the file's first declaration of it. A hook is compared
# across every group of the event, so how the file groups equivalent declarations is not a difference; an absent matcher
# equals an empty one, as dedupe_event reads it; an attribute the file's hook carries that the shipped one does not is
# the host's; and a command the file does not declare under the event is the missing filter's.
# shellcheck disable=SC2016  # jq variables, bound by `--slurpfile` and jq's own `as`
readonly _AI_TOOLS_SETTINGS_MERGE__HOOKS_DIFFERENCE_FILTER='
    def declarations: [ .[] | ((.matcher // "") | tostring) as $matcher | (.hooks // [])[]
                        | {matcher: $matcher, hook: .} ];
    def differing($file_hook): [ .hook | to_entries[] | select(.value != $file_hook[.key]) | .key ];
    if type != "object" or ($shipped[0] | type) != "object" then error else . end
    | . as $cur
    | ($shipped[0].hooks // {}) | to_entries[] as $event
    | ((($cur.hooks // {})[$event.key] // []) | declarations) as $have
    | ($event.value | declarations) as $ship
    | ([ $ship[].hook.command | select(. != null) ] | unique)[] as $command
    | [ $have[] | select(.hook.command == $command) ] as $held
    | select(($held | length) > 0)
    | [ $ship[] | select(.hook.command == $command)
        | . as $declaration
        | [ $held[] | select(.matcher == $declaration.matcher) ] as $same
        | select([ $same[] | .hook as $file_hook | ($declaration | differing($file_hook)) | length == 0 ] | any | not)
        | (if ($same | length) > 0 then ($declaration | differing($same[0].hook))
           else ["matcher"] + ($declaration | differing($held[0].hook)) end) as $attributes
        | "shipped matcher \"\($declaration.matcher)\" -- differing attributes: \($attributes | join(", "))" ]
    | select(length > 0)
    | "\($event.key)\u0000\($command)\u0000\(join("; "))\u0000"'

# ai_tools_settings_merge__find_hook_differences <events-array> <commands-array> <details-array> <deployed> <shipped> :
#   set the three named arrays to the event, the command and the detail of each shipped hook command <deployed> declares
#   under the same event otherwise, one entry per event and command, as the comment on
#   _AI_TOOLS_SETTINGS_MERGE__HOOKS_DIFFERENCE_FILTER states, each a value of its own, so a command holding a tab or a
#   line feed stays whole. Read-only: the merge adds a missing command and removes a repeat, and does not write a
#   matcher or an attribute into a declaration the file holds. Returns 1, the arrays empty, when jq is missing or either
#   file is not a JSON object whose hook declarations read.
ai_tools_settings_merge__find_hook_differences() {
    ai_tools_settings_merge__require_jq || return 1
    _ai_tools_settings_merge__read_hook_fields 3 "${_AI_TOOLS_SETTINGS_MERGE__HOOKS_DIFFERENCE_FILTER}" "$4" "$5" \
        "$1" "$2" "$3"
}

# ── JSON ask entries ─────────────────────────────────────────────────────────────────────────
# A command that sends data off the host carries an `ask` entry in the shipped settings.json, so the operator confirms
# every call (claude-settings.rule.md). The merge leaves the permission arrays as the host wrote them, so a kept file
# does not gain a newly shipped entry, and after an upgrade the host may hold no shipped copy to compare with. Each
# entry is therefore listed here as "<command path>|<entry>", and a kept file is checked against this table. The shipped
# settings.json carries every entry listed here.
readonly -a _AI_TOOLS_SETTINGS_MERGE__ASK_GATES=(
    "/usr/local/lib/ai-tools/typesafe/decide.mjs|Bash(node /usr/local/lib/ai-tools/typesafe/decide.mjs *)"
)

# ai_tools_settings_merge__find_permission_gaps <deployed> <shipped> : compare the permission rule lists of two settings
#   files as sets, for every array-valued key of `permissions`. Prints "missing<TAB><list><TAB><rule>" per rule
#   <shipped> carries that <deployed> does not, and "extra<TAB><list><TAB><rule>" per rule only <deployed> carries, each
#   group in byte order. Order within a list and the lists' place in the object are not differences. Returns 1, printing
#   nothing, when jq is missing or either file is not a JSON object.
ai_tools_settings_merge__find_permission_gaps() {
    ai_tools_settings_merge__require_jq || return 1
    # shellcheck disable=SC2016  # jq variables, bound by `--slurpfile` and jq's own `as`
    jq -r --slurpfile shipped "$2" '
        def lists($o): (($o.permissions // {}) | if type == "object" then . else error end)
            | with_entries(select(.value | type == "array"));
        if type != "object" or ($shipped[0] | type) != "object" then error else . end
        | lists(.) as $have | lists($shipped[0]) as $ship
        | (($ship | keys) + ($have | keys) | unique)[] as $list
        | (($ship[$list] // []) | map(tostring)) as $sl
        | (($have[$list] // []) | map(tostring)) as $hl
        | (($sl - $hl) | unique[] | "missing\t\($list)\t\(.)"),
          (($hl - $sl) | unique[] | "extra\t\($list)\t\(.)")
    ' "$1" 2>/dev/null
}

# ai_tools_settings_merge__read_settings_rest <settings> : print <settings> without its hook declarations and its
#   permission rule lists, keys sorted, so two files that differ only in those, or in key order, print the same text.
#   The hook declarations are compared by ai_tools_settings_merge__merge_hook_declarations and the rule lists
#   by ai_tools_settings_merge__find_permission_gaps. Returns 1 when jq is missing or <settings> is not a JSON object.
ai_tools_settings_merge__read_settings_rest() {
    ai_tools_settings_merge__require_jq || return 1
    jq -S 'if type != "object" then error else . end
        | del(.hooks)
        | if (.permissions | type) == "object"
          then .permissions |= with_entries(select(.value | type != "array"))
               | if .permissions == {} then del(.permissions) else . end
          else . end' "$1" 2>/dev/null
}

# ai_tools_settings_merge__find_ask_gaps <settings> [root] : print each ask entry <settings> does not carry
#   for a command installed under <root> (default /), one per line. Prints nothing when every installed command asks.
#     returns 0  checked     the gaps, if any, are on stdout
#     returns 1  not checked jq is missing, <settings> is not readable JSON, or its permissions.ask is not an array
#   Read-only: the permission arrays are the host's, so a caller reports the gap and does not write the entry.
ai_tools_settings_merge__find_ask_gaps() {
    local settings="$1" root="${2:-}" have gate command entry
    ai_tools_settings_merge__require_jq || return 1
    have="$(jq -r '(.permissions.ask // []) | if type == "array" then .[] else error end' "${settings}" 2>/dev/null)" \
        || return 1
    for gate in "${_AI_TOOLS_SETTINGS_MERGE__ASK_GATES[@]}"; do
        command="${gate%%|*}"
        entry="${gate#*|}"
        [[ -e "${root}${command}" ]] || continue
        grep -qxF -- "${entry}" <<< "${have}" || printf '%s\n' "${entry}"
    done
    return 0
}

# ai_tools_settings_merge__format_ask_fix <settings> <entry>... : print where the entries go in <settings> and the JSON
# to paste there.
#   stdout: line 1 says where, the lines after it are the snippet, shaped for the file as it stands -- the entries alone
#   when `permissions.ask` exists, an `"ask"` array when `permissions` exists without one, and a `"permissions"` object
#   when neither does. Each entry is JSON-encoded. The snippet goes FIRST in its object or array and ends in a comma
#   unless that container is empty, so the pasted file is valid JSON. Returns 1 when jq is missing, <settings> is not
#   a readable JSON object, or its `permissions` or `permissions.ask` is present with the wrong type.
ai_tools_settings_merge__format_ask_fix() {
    local settings="$1" shape empty entry comma=","
    shift
    ai_tools_settings_merge__require_jq || return 1
    shape="$(jq -r 'if type != "object" then error
        elif has("permissions") | not then "none \(length == 0)"
        elif (.permissions | type) != "object" then error
        elif (.permissions | has("ask")) | not then "permissions \(.permissions | length == 0)"
        elif (.permissions.ask | type) != "array" then error
        else "ask \(.permissions.ask | length == 0)" end' "${settings}" 2>/dev/null)" || return 1
    empty="${shape#* }"
    shape="${shape%% *}"
    [[ "${empty}" == true ]] && comma=""
    local -a encoded=()
    for entry in "$@"; do encoded+=("$(jq -n --arg e "${entry}" '$e')"); done
    case "${shape}" in
    ask)
        printf 'paste as the first lines of the "ask" list inside "permissions", right after its [:\n'
        _ai_tools_settings_merge__format_ask_items "" "${comma}" "${encoded[@]}" ;;
    permissions)
        printf 'paste as the first lines inside "permissions", right after its {:\n'
        printf '"ask": [\n'
        _ai_tools_settings_merge__format_ask_items "  " "" "${encoded[@]}"
        printf ']%s\n' "${comma}" ;;
    *)
        printf 'paste as the first lines of the file, right after its opening {:\n'
        printf '"permissions": {\n  "ask": [\n'
        _ai_tools_settings_merge__format_ask_items "    " "" "${encoded[@]}"
        printf '  ]\n}%s\n' "${comma}" ;;
    esac
}

# _ai_tools_settings_merge__format_ask_items <indent> <last> <json-string>... : print the items of a JSON array, a comma
#   after each but the last, which takes <last> ("," when more items follow in the file, "" when none do).
_ai_tools_settings_merge__format_ask_items() {
    local indent="$1" last="$2" i
    shift 2
    for (( i = 1; i <= $#; i++ )); do
        if (( i < $# )); then printf '%s%s,\n' "${indent}" "${!i}"; else printf '%s%s%s\n' "${indent}" "${!i}" "${last}"; fi
    done
}
