#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# /usr/local/lib/ai-tools/secret-patterns.lib.sh
# The secret-name classifier for the ai-tools sandbox: one loader and one matcher, *sourced* (never executed) by every
# component that decides whether a path is a credential file -- the root helpers that change a tree, the claim's
# advisory mark and the launch wrapper's gate and drift line -- so the matcher cannot drift between them. Which consumer
# refuses on which loader outcome, and why the operator's file replaces the shipped set, are secret-handling.rule.md's.
#
# The set is the operator's `<PROJECTS_HOME>/.config/ai-tools/secret-patterns`, owned by the operator 600 inside the 700
# .config/ai-tools (PROJECTS_HOME comes from the operator identity the caller resolves via operator.lib.sh),
# which the root helpers read on the operator's behalf. It REPLACES the shipped set
# in _AI_TOOLS_SECRET_PATTERNS__DEFAULTS rather than adding to it, the shipped exemptions included. The loader validates
# the whole file before it publishes a line of it, and a file it refuses does not leave a set in force: the loader
# returns 1 and the classifier returns a failure status for every path, so a consumer refuses the path or the run
# whether or not it read the load's status.
#
# Do not edit these defaults on a deployed host. The file is rpm-owned and not %config, so an upgrade overwrites it
# and a local edit is lost without a .rpmsave copy. The list is the PUBLIC baseline -- the names credential files carry
# across software in general -- and does not hold any name specific to one deployment: a project-
# or organization-specific name goes in the operator's 600 config, and a name missing from the general baseline goes
# upstream as a pull request.
#
# Config-file format, one entry per line, surrounding whitespace trimmed, blank lines and whole-line '#' comments
# skipped. A line that opens with '!' is an exemption: an absolute path, or an absolute glob whose '*' spans '/', read
# with the project registry's line parser (ai_tools_conf__parse_exclusion_line), so a path takes one quote layer
# and the line may end in a '#' comment; it covers its path and everything under it, matched case-sensitively. Every
# other line is a pattern, taken literally: a basename glob matched case-insensitively (.ENV, Server.KEY, ID_RSA, …).

# Sourced more than once in a single shell (e.g. a helper that re-sources): the readonly declarations would abort
# under `set -e` on the second pass. Return early. Use an if-statement, not `[[ ]] && return` -- the latter returns 1
# when the guard var is unset and trips the sourcing shell's `set -e`.
if [[ -n "${_AI_TOOLS_SECRET_PATTERNS__LOADED:-}" ]]; then
    return 0
fi
readonly _AI_TOOLS_SECRET_PATTERNS__LOADED=1

# The shipped set, in force whenever the operator's config file is missing or does not hold an entry -- the state
# on a host where that operator has never written a line. Basename-safe globs only (no bare 'config' that would match
# innocuous files); matching is case-insensitive, so one stem covers its case variants. The .NET entries are anchored
# to a name (appsettings/web/connectionstrings/…) or an environment segment rather than to an extension --
# secret-handling.rule.md states what a broad '*.*.json' catch-all would quarantine. The two '!' lines exempt
# the package trees a registry publishes, whose files carry names the patterns match, wherever their globs match.
# /usr/share/ai-tools/secret-patterns carries the same set as a file an operator appends from, which this loader does
# not read; tests/unit/secret-patterns.sh holds the two equal, so a change to the set edits both in one commit.
readonly -a _AI_TOOLS_SECRET_PATTERNS__DEFAULTS=(
    '.env' '.env.*' '*.env' 'env' '.envrc' '.environment' '.environment.*' 'environment'
    'secret' 'secrets' 'usersecrets' 'private' 'secret.*' 'secrets.*' '*.secret'
    '*.credential' 'credential' 'credentials' 'credentials.*'
    'password' 'passwords' 'password.*' 'passwords.*'
    'apikey' 'apikeys' 'api_key' 'api_keys' '*.apikey'
    'token' 'tokens' '.token' '*.token'
    'id_rsa' 'id_dsa' 'id_ecdsa' 'id_ed25519' 'authorized_keys'
    '*.ppk' '*.pem' '*.key' '*.priv' '*.p12' '*.pfx' '*.pkcs12'
    '*.jks' '*.keystore' '*.p8' '*.gpg' '*.kdbx' '*.ovpn'
    'secring' 'secring.*' 'privkey' 'privkey.*'
    'kubeconfig' '*.kubeconfig' '.pgpass' '.git-credentials' '.dockercfg' '.htpasswd'
    '.npmrc' '.pypirc' '.netrc' '.boto' '.s3cfg' '.my.cnf' 'my.cnf' '.mylogin.cnf'
    '.vault-token' 'vault_pass' 'vault_pass.*'
    '*.tfvars' '*.tfstate' '*.tfstate.backup'
    'service-account.json' 'service-account-*.json' '*-service-account.json'
    'client_secret.json' 'client_secret_*.json' 'application_default_credentials.json'
    '*.publishsettings' '*.pubxml.user' '*.mobileprovision'
    'connectionstrings.*.json' 'ConnectionString.*.config'
    'commonsettings.*.json' 'CommonSettings.*.config'
    'appsettings.*.json' 'AppSettings.*.config' 'web.*.config' 'App.*.config'
    '*.DEV.*' '*.STAGE.*' '*.PROD.*'
    '*.Development.*' '*.Staging.*' '*.Production.*'
    '!/*/node_modules' '!/*/lib/python*/site-packages'
)

# The conf.lib.sh functions a '!' line is read and matched with. The loader refuses without them, so no consumer
# classifies with the exemptions unread.
readonly -a _AI_TOOLS_SECRET_PATTERNS__CONF_FUNCTIONS=(
    ai_tools_conf__parse_exclusion_line ai_tools_conf__has_glob_characters
    ai_tools_conf__resolve_exclusion_path ai_tools_conf__find_covering_path
)

# _ai_tools_secret_patterns__error <code> <message>: keep <message> in AI_TOOLS_SECRET_PATTERNS__REFUSAL_MESSAGE, then
# print the code on its own line and the message under this library's prefix to stderr -- the plain-mode shape every
# helper's warn() prints and assert_msg reads (messaging.rule.md). This library has no msg.lib.sh: it is sourced by root
# helpers that report before any library loads.
_ai_tools_secret_patterns__error() {
    AI_TOOLS_SECRET_PATTERNS__REFUSAL_MESSAGE="$2"
    printf '%s\nsecret-patterns: %s\n' "$1" "$2" >&2
}

# _ai_tools_secret_patterns__sanitize <text>: set _AI_TOOLS_SECRET_PATTERNS__SANITIZED to <text> with every byte outside
# printable ASCII shown as `?`, the allowlist ai_tools_log__sanitize applies, for a line a refusal prints.
_ai_tools_secret_patterns__sanitize() {
    local LC_ALL=C
    _AI_TOOLS_SECRET_PATTERNS__SANITIZED="${1//[^[:print:]]/?}"
}

# _ai_tools_secret_patterns__publish_defaults: publish the shipped set -- its patterns, its exemptions, and its lines
# as written for the drift comparison. A shipped exemption is a glob, so it is matched as written and not resolved.
_ai_tools_secret_patterns__publish_defaults() {
    local entry
    AI_TOOLS_SECRET_PATTERNS__PATTERNS=(); AI_TOOLS_SECRET_PATTERNS__EXEMPTIONS=()
    AI_TOOLS_SECRET_PATTERNS__EXEMPTION_KINDS=()
    _AI_TOOLS_SECRET_PATTERNS__LINES=("${_AI_TOOLS_SECRET_PATTERNS__DEFAULTS[@]}")
    for entry in "${_AI_TOOLS_SECRET_PATTERNS__DEFAULTS[@]}"; do
        if [[ "${entry}" == '!'* ]]; then
            AI_TOOLS_SECRET_PATTERNS__EXEMPTIONS+=("${entry#!}")
            AI_TOOLS_SECRET_PATTERNS__EXEMPTION_KINDS+=(glob)
        else
            AI_TOOLS_SECRET_PATTERNS__PATTERNS+=("${entry}")
        fi
    done
}

# ai_tools_secret_patterns__load: read the operator's secret-patterns config and publish the set in force:
# AI_TOOLS_SECRET_PATTERNS__PATTERNS, the basename globs, and AI_TOOLS_SECRET_PATTERNS__EXEMPTIONS, the paths the '!'
# lines exempt, with AI_TOOLS_SECRET_PATTERNS__EXEMPTION_KINDS parallel to it: `glob` for a line written with a glob
# character, kept as written, and `path` for a glob-free line, resolved through ai_tools_conf__resolve_exclusion_path
# with the file's owner, so it matches by its real path alone and as a path, whatever characters that path holds.
# The config path is resolved at the call: AI_TOOLS_SECRET_PATTERNS_FILE overrides it (a test hook), else
# `<PROJECTS_HOME>/.config/ai-tools/secret-patterns`, so a caller resolves the operator first
# (ai_tools_operator__resolve_owner for the path's owner, or ai_tools_operator__load_operator) -- a load made
# before the resolve reads the shipped set and marks the set loaded, so the operator's file is never read.
#
# Returns 0 with the file's set, or with the shipped set when the file is absent or does not hold an entry. Returns 1
# with no set published, AI_TOOLS_SECRET_PATTERNS__REFUSAL_MESSAGE set to the message naming the file and the reason,
# and that message printed under its code, when the file is refused: present and not a readable regular file --
# a directory, a dangling symlink, a FIFO, a read access(2) refuses (MSG-S4T9); a '!' line the registry's parser
# refuses, a NUL byte included (MSG-R2N8); a '!' line whose path crosses a symbolic link the sandbox account can change,
# or a directory the caller cannot search (MSG-W2N2); exemptions and no pattern, which would replace the shipped set
# with an empty one (MSG-J7A5); or conf.lib.sh not loaded, so a '!' line cannot be read (MSG-X6V8). The file is opened
# once, and both passes read that open file. Re-callable: each call
# reloads.
ai_tools_secret_patterns__load() {
    local file="${AI_TOOLS_SECRET_PATTERNS_FILE:-${PROJECTS_HOME:-}/.config/ai-tools/secret-patterns}"
    local -a patterns=() exemptions=() exemption_kinds=() lines=()
    local line path fd="" read_path nul_prefix newlines owner_uid="" line_fault="" link_fault=""
    local -i number=0
    AI_TOOLS_SECRET_PATTERNS__REFUSAL_MESSAGE="" _AI_TOOLS_SECRET_PATTERNS__SHIPPED_IN_FORCE=""
    if ! declare -F "${_AI_TOOLS_SECRET_PATTERNS__CONF_FUNCTIONS[@]}" >/dev/null 2>&1; then
        _ai_tools_secret_patterns__error MSG-X6V8 "the config library that reads a '!' line in ${file} is not loaded (conf.lib.sh) -- no path is classified, and every helper that changes a tree refuses; reinstall ai-tools-base"
    elif [[ -e "${file}" || -L "${file}" ]]; then
        # `-f` before the open: a FIFO at the path would block the open, and a directory or a dangling link is refused
        # for what it is, with no read error to interpret.
        if [[ -f "${file}" && -r "${file}" ]] && { exec {fd}< "${file}"; } 2>/dev/null; then
            read_path="/proc/self/fd/${fd}"
            # `read` drops a NUL byte, so `!/a<NUL>b` would read as `!/ab`; a read to the first NUL finds one first.
            if IFS= read -r -d '' nul_prefix < "${read_path}"; then
                newlines="${nul_prefix//[!$'\n']/}"
                number=$(( ${#newlines} + 1 )) line_fault="a NUL byte" line="(the line holding it)"
            fi
            # SC2094: stat reads the open file's owner and does not write it. SC2154: ai_tools_conf__fault
            # and ai_tools_conf__value are set by ai_tools_conf__parse_exclusion_line (conf.lib.sh).
            # shellcheck disable=SC2094,SC2154
            while [[ -z "${line_fault}${link_fault}" ]] && { IFS= read -r line || [[ -n "${line}" ]]; }; do
                number+=1
                line="${line#"${line%%[![:space:]]*}"}"   # trim leading whitespace
                line="${line%"${line##*[![:space:]]}"}"   # trim trailing whitespace
                [[ -z "${line}" || "${line}" == '#'* ]] && continue
                if [[ "${line}" != '!'* ]]; then
                    patterns+=("${line}"); lines+=("${line}")
                    continue
                fi
                if ! ai_tools_conf__parse_exclusion_line "${line}"; then
                    line_fault="${ai_tools_conf__fault}"
                    break
                fi
                path="${ai_tools_conf__value}"
                lines+=("!${path}")
                if ai_tools_conf__has_glob_characters "${path}"; then
                    exemptions+=("${path}"); exemption_kinds+=(glob)
                    continue
                fi
                if [[ -z "${owner_uid}" ]] && ! owner_uid="$(stat -L -c '%u' -- "${read_path}" 2>/dev/null)"; then
                    owner_uid=""
                fi
                if [[ -z "${owner_uid}" ]] || ! ai_tools_conf__resolve_exclusion_path "${path}" "${owner_uid}"; then
                    link_fault="${ai_tools_conf__resolve_refusal:-the owner of the file cannot be read}"
                    break
                fi
                exemptions+=("${ai_tools_conf__value}"); exemption_kinds+=(path)
            done < "${read_path}"
            exec {fd}<&-
            if [[ -n "${line_fault}${link_fault}" ]]; then
                _ai_tools_secret_patterns__sanitize "${line}"
            fi
            if [[ -n "${line_fault}" ]]; then
                _ai_tools_secret_patterns__error MSG-R2N8 "a '!' line is refused (${line_fault}) -- ${file} line ${number}: ${_AI_TOOLS_SECRET_PATTERNS__SANITIZED}; no path is classified, and every helper that changes a tree refuses; $(_ai_tools_secret_patterns__format_line_remedy "${line_fault}")"
            elif [[ -n "${link_fault}" ]]; then
                _ai_tools_secret_patterns__error MSG-W2N2 "a '!' line cannot be resolved -- ${file} line ${number}: ${_AI_TOOLS_SECRET_PATTERNS__SANITIZED}: ${link_fault}; no path is classified, and every helper that changes a tree refuses; write the exemption as the real path, since a link the sandbox account can change does not decide what it opens"
            elif (( ${#exemptions[@]} && ! ${#patterns[@]} )); then
                _ai_tools_secret_patterns__error MSG-J7A5 "the secret-patterns file ${file} holds '!' lines and no pattern -- no path is classified, and every helper that changes a tree refuses; this file replaces the shipped set, so add a pattern beside the '!' lines, or append the shipped set from /usr/share/ai-tools/secret-patterns, starting on a new line"
            fi
        else
            _ai_tools_secret_patterns__error MSG-S4T9 "the secret-patterns file ${file} is present and cannot be read as a regular file -- no path is classified, and every helper that changes a tree refuses; make it a readable file, or remove it to keep the shipped set"
        fi
    fi
    _AI_TOOLS_SECRET_PATTERNS__PATTERNS_LOADED=1
    if [[ -n "${AI_TOOLS_SECRET_PATTERNS__REFUSAL_MESSAGE}" ]]; then
        AI_TOOLS_SECRET_PATTERNS__PATTERNS=(); AI_TOOLS_SECRET_PATTERNS__EXEMPTIONS=()
        AI_TOOLS_SECRET_PATTERNS__EXEMPTION_KINDS=(); _AI_TOOLS_SECRET_PATTERNS__LINES=()
    elif (( ! ${#lines[@]} )); then
        _ai_tools_secret_patterns__publish_defaults
        _AI_TOOLS_SECRET_PATTERNS__SHIPPED_IN_FORCE=1
    else
        AI_TOOLS_SECRET_PATTERNS__PATTERNS=("${patterns[@]}")
        AI_TOOLS_SECRET_PATTERNS__EXEMPTIONS=(${exemptions[@]+"${exemptions[@]}"})
        AI_TOOLS_SECRET_PATTERNS__EXEMPTION_KINDS=(${exemption_kinds[@]+"${exemption_kinds[@]}"})
        _AI_TOOLS_SECRET_PATTERNS__LINES=("${lines[@]}")
    fi
    [[ -z "${AI_TOOLS_SECRET_PATTERNS__REFUSAL_MESSAGE}" ]]
}

# ai_tools_secret_patterns__is_shipped_set_in_force: 0 when the last load published the shipped set because
# the operator's file is absent or holds only comments and blank lines, so a line written there replaces the whole set;
# 1 when the file's own lines are in force, when the load refused the file, and before any load.
ai_tools_secret_patterns__is_shipped_set_in_force() {
    [[ -n "${_AI_TOOLS_SECRET_PATTERNS__SHIPPED_IN_FORCE:-}" ]]
}

# _ai_tools_secret_patterns__format_line_remedy <reason>: print the remedy the operator writes for a '!' line
# ai_tools_conf__parse_exclusion_line refused for <reason>.
_ai_tools_secret_patterns__format_line_remedy() {
    case "$1" in
        unmatched-quote)   printf 'close the quote' ;;
        text-after-quote)  printf 'end the line at the closing quote, or start a # comment after it' ;;
        control-character) printf 'write the path without the control character' ;;
        'a NUL byte')      printf 'write the line without the NUL byte' ;;
        *)                 printf 'write the absolute path: !/path/to/...' ;;
    esac
}

# ai_tools_secret_patterns__get_file_path: print the config path the loader reads for the operator resolved so far,
# whether or not it exists. One resolution shared by the loader and by any caller that reports WHICH file is in force,
# so a report cannot name a path other than the one that was read.
ai_tools_secret_patterns__get_file_path() {
    printf '%s\n' "${AI_TOOLS_SECRET_PATTERNS_FILE:-${PROJECTS_HOME:-}/.config/ai-tools/secret-patterns}"
}

# ai_tools_secret_patterns__format_drift: print how the set in force differs from the shipped set, as one line naming
# the file, what it ADDS, and what of the shipped set it DROPS, the shipped '!' lines among them. Prints nothing
# and returns 1 when the two agree -- which is also the missing-file and empty-file case, since the loader falls back
# to the shipped set there, so a host that has written no line is silent. What the difference costs a host,
# and where the launch wrapper records it, are secret-handling.rule.md's.
#
# Compared as a SET of lines (sorted, de-duplicated), a '!' line by its path as written with the quotes
# off, so a reordered or repeated copy of the shipped set reads as agreement. Each list is capped and carries its count,
# because the report is a prompt to re-read the file rather than a replacement for reading it. A file the loader refuses
# prints the loader's message and returns 0: no set is in force, and every helper that acts on that operator's trees is
# refusing until it is fixed.
ai_tools_secret_patterns__format_drift() {
    [[ -n "${_AI_TOOLS_SECRET_PATTERNS__PATTERNS_LOADED:-}" ]] || ai_tools_secret_patterns__load 2>/dev/null || true
    if [[ -n "${AI_TOOLS_SECRET_PATTERNS__REFUSAL_MESSAGE:-}" ]]; then
        printf 'secret patterns: %s\n' "${AI_TOOLS_SECRET_PATTERNS__REFUSAL_MESSAGE}"
        return 0
    fi
    local -a live baseline added dropped
    mapfile -t live < <(printf '%s\n' "${_AI_TOOLS_SECRET_PATTERNS__LINES[@]}" | LC_ALL=C sort -u)
    mapfile -t baseline < <(printf '%s\n' "${_AI_TOOLS_SECRET_PATTERNS__DEFAULTS[@]}" | LC_ALL=C sort -u)
    mapfile -t added < <(LC_ALL=C comm -23 <(printf '%s\n' "${live[@]}") <(printf '%s\n' "${baseline[@]}"))
    mapfile -t dropped < <(LC_ALL=C comm -13 <(printf '%s\n' "${live[@]}") <(printf '%s\n' "${baseline[@]}"))
    (( ${#added[@]} + ${#dropped[@]} )) || return 1
    printf 'secret patterns: %s replaces the shipped set -- adds %d%s; drops %d%s\n' \
        "$(ai_tools_secret_patterns__get_file_path)" \
        "${#added[@]}"   "$(_ai_tools_secret_patterns__format_list added)" \
        "${#dropped[@]}" "$(_ai_tools_secret_patterns__format_list dropped)"
    return 0
}

# Render an array name as " (a, b, c, +N more)", or nothing when it is empty. Capped at 12: a journald line is read
# at a glance, and the file itself is the place to read the whole set.
_ai_tools_secret_patterns__format_list() {
    local -n _arr="$1"
    local -i cap=12 n="${#_arr[@]}"
    (( n )) || return 0
    local shown
    shown="$(printf '%s, ' "${_arr[@]:0:cap}")"; shown="${shown%, }"
    if (( n > cap )); then
        printf ' (%s, +%d more)' "${shown}" "$(( n - cap ))"
    else
        printf ' (%s)' "${shown}"
    fi
}

# ai_tools_secret_patterns__is_exempt_path <path>: return 0 when a loaded exemption covers <path> or an ancestor of it,
# with AI_TOOLS_SECRET_PATTERNS__COVERING_EXEMPTION holding the first that does, as the set in force holds it: a `glob`
# exemption as written, a `path` exemption as its real path. Return 1, with the variable empty, when none covers it; 3
# while the loaded file is refused; and the finder's own status, neither 0 nor 1, for a match the library could not
# make, with the variable empty on each. Reads the exemptions alone, so it answers for a path whose name no pattern
# matches as for one whose name does. A `glob` exemption covers through ai_tools_conf__find_covering_path; a `path`
# exemption covers itself and the paths under it by string comparison, so no character of a real path is read
# as a pattern, bash's extended patterns among them, which `[[ == ]]` matches whatever extglob is set to. Each kind
# matches case-sensitively, and the caller's nocasematch setting is restored. <path> is the canonical absolute path
# the caller holds: a glob-free exemption is matched by its real path alone. Loads the set on first call.
ai_tools_secret_patterns__is_exempt_path() {
    local path="$1" entry nocasematch_was_on=false
    local -i covering_status=1 index
    AI_TOOLS_SECRET_PATTERNS__COVERING_EXEMPTION=""
    [[ -n "${_AI_TOOLS_SECRET_PATTERNS__PATTERNS_LOADED:-}" ]] || ai_tools_secret_patterns__load || true
    [[ -z "${AI_TOOLS_SECRET_PATTERNS__REFUSAL_MESSAGE:-}" ]] || return 3
    shopt -q nocasematch && nocasematch_was_on=true
    shopt -u nocasematch
    for index in ${AI_TOOLS_SECRET_PATTERNS__EXEMPTIONS[@]+"${!AI_TOOLS_SECRET_PATTERNS__EXEMPTIONS[@]}"}; do
        entry="${AI_TOOLS_SECRET_PATTERNS__EXEMPTIONS[index]}"
        covering_status=0
        case "${AI_TOOLS_SECRET_PATTERNS__EXEMPTION_KINDS[index]-}" in
            path) [[ "${path}" == "${entry}" || "${path}" == "${entry%/}/"* ]] || covering_status=1 ;;
            glob) ai_tools_conf__find_covering_path "${path}" "${entry}" >/dev/null || covering_status=$? ;;
            *)    covering_status=2 ;;
        esac
        (( covering_status == 1 )) || break
    done
    ! ${nocasematch_was_on} || shopt -s nocasematch
    (( covering_status != 0 )) || AI_TOOLS_SECRET_PATTERNS__COVERING_EXEMPTION="${entry}"
    return "${covering_status}"
}

# ai_tools_secret_patterns__is_secret_path <path>: return 0 when the basename of <path> matches a loaded pattern
# (case-insensitive glob) and no loaded exemption covers <path> or an ancestor of it
# (ai_tools_secret_patterns__is_exempt_path), 1 otherwise; return 3 while the loaded file is refused, and the finder's
# own status, neither 0 nor 1, for a match the library could not make -- every caller refuses the path or the run
# on either, and on an exemption of any other kind. What decided the call is published beside the status:
# AI_TOOLS_SECRET_PATTERNS__MATCHED_PATTERN, the pattern the basename matched,
# and AI_TOOLS_SECRET_PATTERNS__COVERING_EXEMPTION, the exemption that covered the path, each as the set in force holds
# it. Each is empty for a path no pattern names, and each is cleared on a status other than 0 or 1. Loads the set
# on first call. The basename match runs first, so a path no pattern names does not walk its ancestors. Both matches run
# in this shell, and the caller's nocasematch setting is restored after each, so a caller relying on a case-sensitive [[
# ]] or case statement is unaffected.
# shellcheck disable=SC2034  # both published values are outputs, read by ai-tools-secrets and the test suite
ai_tools_secret_patterns__is_secret_path() {
    local path="$1" base pattern nocasematch_was_on=false
    local -i classification_status=1 covering_status=0
    AI_TOOLS_SECRET_PATTERNS__MATCHED_PATTERN="" AI_TOOLS_SECRET_PATTERNS__COVERING_EXEMPTION=""
    base="${path##*/}"
    [[ -n "${_AI_TOOLS_SECRET_PATTERNS__PATTERNS_LOADED:-}" ]] || ai_tools_secret_patterns__load || true
    [[ -z "${AI_TOOLS_SECRET_PATTERNS__REFUSAL_MESSAGE:-}" ]] || return 3
    shopt -q nocasematch && nocasematch_was_on=true
    shopt -s nocasematch
    for pattern in "${AI_TOOLS_SECRET_PATTERNS__PATTERNS[@]}"; do
        # shellcheck disable=SC2053  # the unquoted side is the operator's glob, matched as a pattern
        if [[ "${base}" == ${pattern} ]]; then classification_status=0; break; fi
    done
    ${nocasematch_was_on} || shopt -u nocasematch
    (( classification_status == 0 )) || return 1
    AI_TOOLS_SECRET_PATTERNS__MATCHED_PATTERN="${pattern}"
    ai_tools_secret_patterns__is_exempt_path "${path}" || covering_status=$?
    case "${covering_status}" in
        0) return 1 ;;
        1) return 0 ;;
        *) AI_TOOLS_SECRET_PATTERNS__MATCHED_PATTERN=""; return "${covering_status}" ;;
    esac
}
