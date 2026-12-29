#!/usr/bin/env node
// PreToolUse hook for Claude Code's Bash tool (wired up in .claude/settings.json).
//
// Threat model: this hook prevents an agent that is following instructions
// from carelessly or accidentally (a) writing to the wrong GitHub repository,
// (b) running destructive git commands, or (c) touching the live DNS host:
// running an installer, configure.py, monitor.py (even `--dry-run`, which
// calls the live Tailscale API with real credentials), dns-upstream-check.py
// against real paths, `sudo`, systemctl/service on dnsmasq/stubby/the units,
// the dnsmasq/stubby daemons, or any Tailscale API call. It is NOT a sandbox
// against deliberate obfuscation (eval of built strings, shell variables,
// scripts written to disk and executed, aliases, ...). The real boundaries are
// token scope / the Hive GitHub App's repository access, the files'
// permissions on the host, and review of the changes (docs/risk-tiers.md);
// findings that need deliberate obfuscation are out of scope here.
//
// Why: this repository is the source of an existing DNS server's failover
// setup. The installers rewrite /etc/dnsmasq.conf and enable timers as root;
// monitor.py talks to the real Tailscale API and can switch the whole
// tailnet's DNS off; dns-upstream-check.py rewrites /run/dns-upstream and
// SIGHUPs the real dnsmasq. Running any of them "to see what happens" changes
// production. Code is exercised only through the unit tests (fakes, temp
// dirs) and the e2e test inside a throwaway container. And a bare `gh` write
// in a clone resolves its target from git remotes or gh's default, which is
// how an agent files issues or PRs on the wrong repository.
//
// Protocol (https://docs.anthropic.com/en/docs/claude-code/hooks): the hook
// receives JSON on stdin ({ tool_name, tool_input: { command } }). Exit 0 lets
// the call proceed; exit 2 blocks it and feeds stderr back to the model.
//
// What is blocked (fail closed when unsure):
//   GitHub / git
//   - gh pr|issue|discussion|release|workflow|run|label|repo|secret|variable|
//     ruleset|cache subcommands that are not read-only and do not target
//     Danathar/dns-failover via --repo/-R or a GH_REPO= prefix; a
//     write whose arguments name a github.com URL of another repository.
//   - gh api with a mutating method (or -f/-F/--input body) against anything
//     outside repos/Danathar/dns-failover; GraphQL mutations.
//   - git push with force, --mirror, a remote other than `origin`, a URL
//     remote, or no explicit remote.
//   - git config / git remote changes that re-point `origin` or push URLs.
//   - git options that write a file, read outside the repository or run a
//     program on the pre-approved read commands: --output[=FILE], --no-index,
//     --ext-diff, git grep -O/--open-files-in-pager, --exec-path=DIR,
//     --shallow-file (reads a file the index need not hold), and
//     `-c` keys such as diff.external, core.fsmonitor, core.pager, alias.*, protocol.*
//     (protocol.ext.allow=always); --upload-pack (and its abbreviations such
//     as --upl), --exec and clone/ls-remote -u on git
//     fetch|pull|clone|ls-remote|archive, which run the named program;
//     GIT_* / PAGER / EDITOR variables (inline or exported) other than
//     identity and no-op pagers (GIT_EXTERNAL_DIFF=, GIT_TRACE=FILE, GIT_DIR=, ...).
//     After `set -a` (or `set -o allexport`, `shopt -so allexport`, a child
//     shell started with `bash -a`, `-o allexport` or SHELLOPTS set, the same in
//     an eval string, a `source /dev/stdin` text or a trap action, or a set word
//     bash expands such as `set -$o`) a plain assignment of one of them counts
//     as an export, as `declare -x` and `typeset -x` do, and read, printf -v,
//     for, select, getopts, let, wait -p and `${NAME:=value}` are refused.
//   - `git diff` naming a file that can hold secrets (.env, .env.*, .netrc,
//     _netrc, .git-credentials, *.pem, *.key, *.priv, *.p12, *.pfx, *.jks,
//     *.keystore, .npmrc, id_rsa and the other SSH private keys, any file under
//     .ssh/ but *.pub, gh/hosts.yml, .docker/config.json, containers/auth.json,
//     .aws/credentials, .kube/config, gcloud/application_default_credentials.json,
//     git/credentials), or a path outside
//     the checkout (`/dev/null`, `~/x`, `$PWD/x`, `../x`). git diffs two operands as
//     plain files with no flag at all. After a folder change out of the
//     checkout (cd, pushd, `git -C`, `env -C`, a wrapper) a relative path is
//     outside it too: every path after `--`, and two or more operands. From
//     there `git diff` is refused whatever its operands, as `git log` is
//     (below), unless `git -C` brings git back inside.
//   - shellcheck, and a shell without -c (the pre-approved `bash -n`), with an
//     operand, an option's =VALUE or a `<` stdin file naming one of the same
//     secret files: they print lines of the files they read. shellcheck and
//     `bash -n` are also refused any such word outside the checkout
//     (`~/.pypirc`, `/tmp/x`, `../x`, `<../x`), since no list of secret names
//     is complete.
//   - shellcheck with --check-sourced (`-a`, in a cluster such as `-xa`, or
//     any prefix of the long name from `--c`): it reports every finding in a
//     file the script sources, quoting the lines, and the script can be a
//     here-string that sources `.env` or `~/.pypirc`, a file no operand names.
//     `-x` alone is fine. SHELLCHECK_OPTS, which shellcheck splits into words
//     and puts in front of its own arguments, is held to the same rules when
//     it is assigned in front of shellcheck (`SHELLCHECK_OPTS=-x shellcheck
//     x.sh`); assigned anywhere else (a statement of its own, export,
//     declare, read, ...) it is refused, since it would reach a later
//     shellcheck unseen.
//   - a redirection that writes a path on git (`git diff HEAD >.env`
//     truncates the file before git runs), and an input redirection on git
//     from a file outside the checkout, a word bash rewrites, a descriptor
//     (`<&3`) or a file that can hold secrets (`git log --stdin
//     <~/.git-credentials`); the same redirections written after a group
//     that holds git (`{ }`, `( )`, `if`, `for`, `while`, `case`, also behind
//     `coproc`), which bash applies to every command inside it; and an `exec`
//     that opens such an input for the whole shell (`exec <.env; git log
//     --stdin`), also from the text of an eval or a trap action (#272);
//     a redirection on a call to a shell function defined on a line that
//     runs git (`f() { git log --stdin; }; f <.env`), whichever line of an
//     eval or trap defines it; a redirection written on an eval whose text
//     runs git or calls such a function (`eval git diff HEAD >.env`, `eval f
//     >.env`), which bash opens before eval runs the text, and a group that
//     holds such an eval counts as a group that holds git
//     (`{ eval git diff HEAD; } >.env`); the same redirection on a `source
//     /dev/stdin` whose text runs git (#291); and several input redirections on one piece
//     of a line that runs git or an exec, when any of them is unsafe
//     (`git log --stdin <.env 3<revs.txt`). A read-write `<>` counts as a
//     write (`git log -1 1<>notes.txt`).
//   - a redirection that writes a path on a pre-approved checker or test
//     command (shellcheck, ruff, pytest, coverage, `bash -n`, `node --test`,
//     the policy checker, tests/e2e/run.sh): `shellcheck --version
//     >.claude/hooks/guard-bash.mjs` truncates the hook under an allow rule
//     meant for a read-only check (#302); the same write after a group that
//     holds one (`{ shellcheck --version; } >FILE`, a subshell, `if`, `for`,
//     or a call of a function defined on that line), or on an `eval` or
//     `source /dev/stdin` that runs one, is refused too.
//   - the same commands, and git, with LD_* (LD_PRELOAD, LD_AUDIT,
//     LD_LIBRARY_PATH) or BASH_ENV set inline or exported, which run another
//     file inside the approved one; ruff with RUFF_OUTPUT_FILE, which writes
//     its report over the file it names.
//   - a nameref (`declare -n`, `typeset -n`, `local -n`) to a variable that is
//     refused when set, such as GIT_EXTERNAL_DIFF, PYTHONPATH or LD_PRELOAD,
//     on any command line: setting the reference sets that variable (#345).
//     So is a nameref target written with `+=`, and `for` or `select` over a
//     name the line makes a nameref, which points it at each listed word.
//   - PS4 set to anything but plain text, on any command line: under `set -x`
//     (or SHELLOPTS=xtrace) bash expands it before each command it traces, so
//     `PS4='$(./x)'; set -x; git log` runs ./x (#332). A value holding `$`, a
//     backtick or a backslash is refused, and so is PS4 set as an array, by
//     `${PS4:=value}`, by any `${!name:=value}`, through or as a nameref, or by
//     read, printf -v and the like.
//   - `git log` and `git show` from a shell or wrapper that has left the
//     checkout (cd, pushd, `env -C`, a session directory outside it), also
//     inside a substitution, unless `git -C` brings git back inside: they
//     read the repository and configuration of the folder they run in. So is
//     either with `git -C` on a line that mentions ln, mv or cp.
//   - an assignment to HOME, XDG_CONFIG_HOME or PATH (or `NAME+=`): in front
//     of any command, through `env NAME=value`, as a statement of its own,
//     or as an operand of export/declare/typeset/local/readonly. The first
//     two choose the global git config file, PATH chooses which git runs.
//     The same names, and the GIT_CONFIG_* ones, assigned by read, mapfile,
//     getopts, printf -v, wait -p, let or a loop variable, or named in an arithmetic
//     command or expansion (`(( PATH = 1 ))`, `: $(( HOME = 1 ))`, `$[ HOME = 1 ]`,
//     `${x:HOME=1}`, `[[ x=HOME=1 -eq 1 ]]`, an integer variable's value, an
//     array subscript such as `a[HOME=1]=x`, `${a[HOME=1]}` or
//     `test -v 'a[HOME=1]'` or `wait -p 'a[HOME=1]'`), as a descriptor variable (`exec {HOME}>x`), through
//     a nameref (`declare -n r=HOME; r=/tmp`) or after the `time` keyword
//     (`time HOME=/tmp`). read, mapfile, readarray, printf -v, for and select
//     giving an integer variable (`declare -i n`) a value are refused: bash
//     evaluates that value as arithmetic. So is `${n:=value}` when the value
//     names one of them or holds an expansion.
//   - git, node, python/pytest, curl/wget, systemctl/service/tailscale,
//     shellcheck or a shell run through xargs: xargs appends words read at
//     run time (`printf '%s\n' --output=FILE | xargs git log`, `echo
//     ~/.pypirc | xargs shellcheck`, `xargs -a list.txt shellcheck`), so none
//     of the argument checks here could see them. Name the files instead
//     (`shellcheck install-dns-failover.sh tests/e2e/*.sh`).
//   - `bash -n` (pre-approved syntax check) with a word beginning with +
//     (`+n`, `+o noexec` turn -n off and run the script) or one bash could
//     expand into such a word ({, }, *, ?, [, $, backtick).
//   node
//   - `node --test` with any option outside the test-runner allowlist
//     (--import, --require/-r, --loader, module reporters,
//     --test-reporter-destination=FILE, ...), and node with NODE_OPTIONS or
//     another NODE_* variable set inline or exported; node -e/-p code that
//     names api.tailscale.com.
//   python
//   - `python3 -m pytest` / `pytest` / `python3 -m coverage` (pre-approved in
//     .claude/settings.json) with any option outside an allowlist of
//     reporting/selection options: -p, --pyargs, -c/--config-file, --rootdir,
//     -o/--override-ini, --confcutdir, --basetemp, --junitxml, -W, ... all load
//     code, read another config or write files. Test operands must be paths
//     inside the project. PYTEST_*, COVERAGE_* and PYTHON* variables (inline
//     or exported) other than a short no-op list are refused: PYTEST_ADDOPTS /
//     PYTEST_PLUGINS inject `-p`, PYTHONPATH / PYTHONSTARTUP load code.
//   - python (any version) with a protected script as an operand, or with
//     `-c` code that names one (see below) or api.tailscale.com.
//   Host-modifying commands
//   - Executing install-dns-failover.sh, tailscale-dns-failover/install.sh,
//     tests/e2e/in-container.sh (it runs the installers), configure.py or
//     monitor.py (any arguments, including --dry-run): directly, via
//     bash/sh/zsh/dash/ksh/fish/..., source, `.`, python,
//     env/timeout/xargs/flock/watch/other wrappers, `find -exec`,
//     systemd-run, or via `distrobox enter` / `toolbox run`. The
//     only exemption is the e2e harness: `podman run ...` / `docker run ...`
//     with a `tests/e2e` path (the scripts then run inside a throwaway
//     container).
//   - dns-upstream-check.py unless EVERY one of these holds: `--no-reload`
//     is present, `--directory` and `--pid-file` are given, and both resolve
//     (symlinks followed, checked on disk) to a path strictly inside the OS
//     temp dir, /tmp, /var/tmp or a `tests/` directory of this project; the
//     directory exists, and the pid file's parent exists. Only the listed
//     options are accepted, spelled in full: argparse would otherwise accept
//     abbreviations (`--dir`, `--no-rel`) this hook cannot match. Relative or
//     expanding paths ($, `, ~, .., globs) never qualify.
//   - sudo / doas / pkexec / run0 / su / runuser in any position of a wrapper
//     chain, including behind systemd-run, flatpak-spawn and `find -exec`.
//   - any command this hook checks (git, python, pytest, node, a shell, ...)
//     behind systemd-run, flatpak-spawn or bwrap, whatever their arguments,
//     and a command string one of their arguments carries that names one
//     (`script -qc '...'`, `env -S '...'`): the command runs in the home
//     folder or a folder their options pick, without the settings env (#216).
//     A string handed to echo, printf or grep there is data and not read.
//   - systemctl subcommands that change state (start, stop, restart, reload,
//     enable, disable, mask, kill, daemon-reload, edit, link, ...) unless the
//     call is plainly `--user` and names none of dnsmasq, stubby or this
//     project's units; every `service` call except exactly
//     `service --status-all` (`service NAME status` is refused too);
//     pkill/killall naming dnsmasq or stubby.
//   - the dnsmasq and stubby daemons (also as /usr/sbin/dnsmasq, via
//     /etc/init.d/): only the validate-and-exit forms `dnsmasq --test`
//     (with --conf-file) and `stubby -i`, plus --version/--help, are fine.
//     `tailscaled` is never fine. Behind a program this hook does not list
//     (`setarch x86_64 tailscaled`) a daemon's name counts as that daemon,
//     unless the program is a look-up tool (pgrep, pidof, journalctl, ps,
//     man, dpkg, ls, ...; see DAEMON_LOOKUP_PROGRAMS).
//   - `tailscale` CLI subcommands other than status/version/ip/ping/netcheck/
//     whois/help: `tailscale set --accept-dns` is the change monitor.py makes.
//   - curl/wget/http/https/xh naming tailscale.com (the API lives at
//     api.tailscale.com), or reading URLs from a config/input file (-K,
//     --config, -i, --input-file) where this hook cannot see them.
//   - distrobox/toolbox enter and podman/docker exec/attach: they reach the
//     developer's real long-lived container (distrobox containers are
//     podman containers), bypassing every rule above.
//
// Parsing notes: redirections (`>log`, `2>&1`, `&>f`, `<file`) end the word
// and are not arguments, so `./monitor.py>log` is still the script. A shell
// or python with no script operand that reads a protected script on stdin
// (`cat install-dns-failover.sh | sh`, `bash -s < install.sh`,
// `bash -c "$(cat install.sh)"`) counts as running it. Text the line itself
// feeds such a shell (what `echo` or `printf` pipes into it, a here-string, a
// heredoc) is checked as if typed; any other quoted heredoc body is data.
// Wrappers (env, timeout, xargs, time, flock, watch, taskset, chrt, unshare,
// nsenter, setpriv, chroot, busybox, exec -a, ...) are looked through to the
// command they run, not to a later argument; so are
// `find -exec|-execdir|-ok|-okdir CMD ... ;`, the body after `function NAME` and
// the command after `coproc`. The wrapper list is closed: a wrapper outside
// it hides its command. Wrapper options are read as getopt reads them, so a
// packed (`env -iu X`) or abbreviated (`env --uns X`) option's value is not
// taken for the command. A word is read as the shell reads it:
// `$'...'` escapes (`\xHH`, `\NNN`, `\uHHHH`) and `$"..."` are decoded, and
// a command name that braces (`{git,}`) or a wildcard in a path
// (`/usr/bin/g?t`) can build into a checked one counts as that command. A
// `$'...'` string holding `\'`, or `\c` before a quote or backslash, is
// refused (see MISREAD_ANSI_C). A plain `cd DIR` inside the project is followed; any other directory change
// (`eval cd DIR`, `{cd,} DIR`, `$X DIR`, popd, a cd out of the project, a
// relative cd on a line that mentions CDPATH, see MENTIONS_CDPATH) leaves
// the working directory unknown for the rest of the command line, so the
// checks that need it (pytest operands, `git diff` paths, relative container
// mounts) refuse.
// Deliberate obfuscation (variables, built strings, scripts written then run)
// stays out of scope.
//
// The reading itself (words, quotes, `$'...'`, substitutions, heredocs, brace
// and wildcard names, wrappers, command strings, the git option and
// environment rules, the time budget) is the shared shell-reader.mjs, the same
// file in every repository that carries this guard; this file holds this
// repository's policy.
//
// Read-only gh commands (view, list, status, diff, checks, api GET, ...) are
// always allowed. The command is split into segments on && || ; | & newlines,
// subshells and command substitutions; shell -c, eval, watch and
// `flock FILE -c` strings are analysed recursively, and so is the text a
// `source`/`.` of /dev/stdin, /dev/fd/N or /proc/self/fd/N reads from a
// here-string, heredoc, `cat` of one or plain `echo` (text it cannot read is
// refused; other spellings of those paths are obfuscation, out of scope). Quoted text is data, so a quoted "sudo" or script name inside
// an `echo` or a read-only command is fine.

import { basename, dirname, join, isAbsolute, resolve } from 'node:path';
import { readFileSync, lstatSync, realpathSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
// Reading the command line as the shell would is shared with the other
// repositories that carry this guard; see shell-reader.mjs. That file is the
// same in all of them (tests/shell-reader.test.mjs next to this file pins its
// sha256), so a reading fix lands in its canonical copy in Danathar/akmods
// first and is copied here byte for byte. What is refused, and why, stays here.
import {
    ANSI_C_ESCAPES, ARGUMENT_ONLY_PROGRAMS, braceForms, BUDGET_MS, changesDirectory, CHDIR, closeParen,
    COMMAND_STRING_SEPARATORS, commandNameReader, commandStrings, EXEC_GIT_CONFIG, expandWrapperOptions,
    extractSubstitutions, FIND_EXEC, firstWord, fishScripts, GIT_EXEC_OPTION, GIT_SHORT_UPLOAD_PACK, GIT_UPLOAD_PACK_OPTION, GIT_UPLOAD_PACK_SUBCOMMANDS, isAssignment,
    KEYWORDS, MAX_UNLISTED_INNER, OverBudget, REFUSED_GIT_OPTION, RISKY_GIT_CONFIG, riskyEnv,
    SAFE_ENV, SHELLS, spend, startBudget, tokenize, unquoted, walkExpanded, WATCHED_ENV, WRAPPERS, wrapperTarget,
} from './shell-reader.mjs';

// Re-exported for the tests and tools that import them from the guard.
export { BUDGET_MS, extractSubstitutions, tokenize } from './shell-reader.mjs';

export const REPO = 'danathar/dns-failover';

const GUIDANCE =
    'Hard rules for this repository: never run an installer, configure.py, monitor.py (not even --dry-run: it calls the live ' +
    'Tailscale API), dns-upstream-check.py against real paths, sudo, systemctl/service on dnsmasq/stubby/the units, or any ' +
    'Tailscale API call on the host; exercise code only through python3 -m pytest and the tests/e2e container harness. ' +
    'GitHub writes go to Danathar/dns-failover (add `--repo Danathar/dns-failover`), ' +
    'and git pushes only to `origin`.';

// gh command groups whose non-read actions mutate a repository.
// Value = actions that are read-only (or purely local) and need no --repo.
const GH_GROUPS = {
    pr: ['view', 'list', 'status', 'diff', 'checks', 'checkout'],
    issue: ['view', 'list', 'status'],
    release: ['view', 'list', 'download', 'verify', 'verify-asset'],
    workflow: ['view', 'list'],
    run: ['view', 'list', 'watch', 'download'],
    label: ['list'],
    repo: ['view', 'list', 'clone', 'gitignore', 'license'],
    secret: ['list'],
    variable: ['list', 'get'],
    ruleset: ['list', 'view', 'check'],
    cache: ['list'],
    discussion: ['view', 'list'],
    codespace: ['list', 'view', 'logs', 'ports'],
};

// gh groups outside GH_GROUPS that may run without a repo target.
// true = every action is read-only or local; array = only those actions.
const GH_OTHER_READONLY = {
    auth: ['status'],
    browse: true,
    search: true,
    status: true,
    config: ['get', 'list'],
    alias: ['list'],
    extension: ['list', 'search', 'browse'],
    'ssh-key': ['list'],
    'gpg-key': ['list'],
    org: ['list'],
    project: ['list', 'view', 'field-list', 'item-list'],
    attestation: ['verify', 'inspect', 'trusted-root'],
    completion: true,
    help: true,
    version: true,
};

// These look a program up by its name or path and never run it, so behind them
// a DNS or Tailscale daemon's name is not read as a command (`pgrep -a
// dnsmasq`, `journalctl -u stubby`, `ls -l /usr/sbin/tailscaled`). Behind any
// other program it is: `setarch x86_64 tailscaled` starts the daemon. As with
// ARGUMENT_ONLY_PROGRAMS only the bare spelling counts, and leaving a look-up
// tool out can only over-refuse.
const DAEMON_LOOKUP_PROGRAMS = new Set([
    'pgrep', 'pidof', 'ps', 'pstree', 'lsof', 'journalctl', 'man', 'whatis', 'apropos', 'apt', 'apt-cache', 'dpkg',
    'dpkg-query', 'rpm', 'ls', 'stat', 'file', 'readlink', 'realpath', 'type',
]);

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/** Normalise OWNER/REPO, HOST/OWNER/REPO, or a github URL to "owner/repo". */
export function normalizeRepo(value) {
    return String(value)
        .trim()
        .toLowerCase()
        .replace(/^(?:https?:\/\/|git@|ssh:\/\/git@)?github\.com[/:]/, '')
        .replace(/\.git$/, '')
        .replace(/\/+$/, '');
}

/** True if a word is a github.com URL (or git@/ssh form) for a repository other than REPO. */
export function namesOtherRepo(word) {
    const m = /^(?:https?:\/\/|git@|ssh:\/\/git@)github\.com[/:]([^/\s]+\/[^/\s]+?)(?:\.git)?(?:\/.*)?$/i.exec(
        String(word)
    );
    return m !== null && m[1].toLowerCase() !== REPO;
}

function isTarget(value) {
    return normalizeRepo(value) === REPO;
}

/**
 * Extract the effective --repo/-R value from gh args, or null. gh honours the
 * LAST repeated flag, so a fork flag followed by another repo must not pass:
 * if any value is not the fork, that one is returned; otherwise the last.
 */
function repoFlag(args) {
    const values = [];
    for (let i = 0; i < args.length; i++) {
        const a = args[i];
        if (a === '--repo' || a === '-R') values.push(args[++i] ?? '');
        else if (a.startsWith('--repo=')) values.push(a.slice(7));
        else if (a.startsWith('-R') && a.length > 2 && !a.startsWith('--')) values.push(a.slice(2));
    }
    if (!values.length) return null;
    return values.find((v) => !isTarget(v)) ?? values[values.length - 1];
}

const block = (reason) => ({ blocked: true, reason: `${reason}\n${GUIDANCE}` });

// ---------------------------------------------------------------------------
// gh
// ---------------------------------------------------------------------------

function checkGhApi(args) {
    let method = null;
    let hasBody = false;
    const positionals = [];
    for (let i = 0; i < args.length; i++) {
        const a = args[i];
        if (a === '-X' || a === '--method') method = (args[++i] ?? '').toUpperCase();
        else if (a.startsWith('--method=')) method = a.slice(9).toUpperCase();
        else if (/^-X./.test(a)) method = a.slice(2).toUpperCase();
        else if (['-f', '-F', '--field', '--raw-field', '--input'].includes(a)) {
            hasBody = true;
            i++;
        } else if (/^--(field|raw-field|input)=/.test(a) || /^-[fF]./.test(a)) hasBody = true;
        else if (['-H', '--header', '--hostname', '-q', '--jq', '-t', '--template', '--cache'].includes(a)) i++;
        else if (!a.startsWith('-')) positionals.push(a);
    }
    const endpoint = (positionals[0] ?? '').replace(/^\/+/, '');
    const mutating = method ? !['GET', 'HEAD'].includes(method) : hasBody;
    const isGraphql = endpoint.toLowerCase() === 'graphql';

    if (isGraphql) {
        // GraphQL is always POST; allow queries, refuse mutations (target unknowable).
        if (args.some((a) => /\bmutation\b/i.test(a))) {
            return block('Blocked: `gh api graphql` mutation. The target repository cannot be verified.');
        }
        // The query must be a visible literal: a body from a file/stdin (--input,
        // query=@file) or a shell variable could hide a mutation.
        const query = args.map((a) => /^query=([\s\S]*)$/.exec(a)).find(Boolean);
        const opaque =
            args.some((a) => a === '--input' || a.startsWith('--input=')) ||
            !query ||
            /^[@$]/.test(query[1]);
        if (opaque) {
            return block('Blocked: `gh api graphql` without an inline literal `-f query=...`; the request cannot be inspected for mutations.');
        }
        return null;
    }
    if (!mutating) return null;

    // `{owner}/{repo}` placeholders resolve to gh's default repo, which may be a different repository.
    const m = /^repos\/([^/]+\/[^/?#]+)(?:[/?#]|$)/i.exec(endpoint);
    if (m && m[1].toLowerCase() === REPO) return null;

    return block(
        `Blocked: mutating \`gh api\` call (${method ?? 'implicit POST'}) to "${endpoint || '?'}"; ` +
            'only paths under repos/Danathar/dns-failover are allowed.'
    );
}

function checkGh(args, envRepo) {
    // Locate group and action (first two non-flag words).
    // The value of --repo/-R is not a command word, wherever the flag sits
    // (`gh -R chrisvel/tududi pr create` must still resolve to group "pr").
    const plain = args.filter((a, n) => !a.startsWith('-') && !['--repo', '-R'].includes(args[n - 1]));
    const group = plain[0];
    if (!group) return null;

    if (group === 'api') return checkGhApi(args.slice(args.indexOf('api') + 1));
    if (!Object.hasOwn(GH_GROUPS, group)) {
        // Fail closed: groups outside GH_GROUPS pass only via the explicit
        // read-only allowlist (GH_OTHER_READONLY). This also covers `gh alias set`,
        // which could define an alias that hides a write.
        const allowed = GH_OTHER_READONLY[group];
        if (allowed === true || (Array.isArray(allowed) && allowed.includes(plain[1] ?? ''))) return null;
        return block(
            `Blocked: \`gh ${group} ${plain[1] ?? ''}\` is not on the read-only allowlist ` +
                '(unknown or mutating gh command; the target repository cannot be verified).'
        );
    }

    const action = plain[1] ?? '';
    const flagRepo = repoFlag(args);
    const target = flagRepo ?? envRepo;

    if (group === 'repo' && action === 'set-default') {
        const rest = plain.slice(2);
        if (args.includes('--view') || args.includes('-v')) return null;
        if (rest.length === 1 && isTarget(rest[0])) return null;
        return block('Blocked: `gh repo set-default` must be `gh repo set-default Danathar/dns-failover` (or --view).');
    }

    if (GH_GROUPS[group].includes(action)) return null; // read-only

    // A write whose arguments name another repository's github.com URL
    // (`gh pr merge https://github.com/other/x/pull/1`): gh uses the URL, not
    // --repo, so it is refused even when --repo points at this repository.
    const other = args.find(namesOtherRepo);
    if (other !== undefined) {
        return block(`Blocked: \`gh ${group} ${action}\` names another repository ("${other}").`);
    }

    if (group === 'repo') {
        // Repo-scoped writes take the repo as a positional argument.
        const positional = plain.slice(2);
        if (isTarget(flagRepo ?? '') || (positional.length && isTarget(positional[0])) || isTarget(envRepo ?? '')) return null;
        return block(`Blocked: \`gh repo ${action}\` without an explicit Danathar/dns-failover target.`);
    }

    if (target === null) {
        return block(`Blocked: \`gh ${group} ${action}\` has no --repo/-R/GH_REPO; gh would resolve the repository from git remotes or its default.`);
    }
    if (!isTarget(target)) {
        return block(`Blocked: \`gh ${group} ${action}\` targets "${target}", not Danathar/dns-failover.`);
    }
    if (group === 'pr' && action === 'create') return checkPrCreate(args);
    return null;
}

/** Convention: PRs are created with an explicit `--base main` and `--head <branch>`. */
function checkPrCreate(args) {
    // Flags whose value must be skipped so e.g. `--body "-Bump deps"` is not read as `-B`.
    const takesValue = new Set([
        '--title', '-t', '--body', '-b', '--body-file', '-F', '--label', '-l', '--assignee', '-a',
        '--reviewer', '-r', '--milestone', '-m', '--project', '-p', '--template', '-T',
    ]);
    const flagValue = (long, short) => {
        let found = null;
        for (let i = 0; i < args.length; i++) {
            const a = args[i];
            if (a === long || a === short) found = args[i + 1] ?? '';
            else if (a.startsWith(`${long}=`)) found = a.slice(long.length + 1);
            else if (a.startsWith(short) && a.length > 2 && !a.startsWith('--')) found = a.slice(2); // -Bdevelop
            if (a === long || a === short || takesValue.has(a)) i++; // skip this flag's value
        }
        return found; // gh honours the last occurrence of a repeated flag
    };
    const base = flagValue('--base', '-B');
    const head = flagValue('--head', '-H');
    if (base !== 'main') {
        return block('Blocked: `gh pr create` needs an explicit `--base main`.');
    }
    if (!head) {
        return block('Blocked: `gh pr create` needs an explicit `--head <branch>`.');
    }
    return null;
}

// ---------------------------------------------------------------------------
// git
// ---------------------------------------------------------------------------

// The git option, `-c` key and environment rules are in shell-reader.mjs
// (RISKY_GIT_CONFIG, EXEC_GIT_CONFIG, REFUSED_GIT_OPTION, the upload-pack and
// exec options, WATCHED_ENV / SAFE_ENV and riskyEnv()).

// This repository also watches the variables python, pytest and coverage read
// to load code, inject options or write files (PYTHONPATH, PYTHONSTARTUP,
// PYTEST_ADDOPTS, PYTEST_PLUGINS, COVERAGE_PROCESS_START, ...), wherever the
// shared riskyEnv() is asked: every PYTHON* / PYTEST_* / COVERAGE_* name is
// refused unless PYTHON_SAFE_ENV lists it.
const PYTHON_ENV = /^(PYTHON|PYTEST_|COVERAGE_)/;
const PYTHON_SAFE_ENV = new Set([
    'PYTHONDONTWRITEBYTECODE', 'PYTHONUNBUFFERED', 'PYTHONHASHSEED', 'PYTHONUTF8', 'PYTHONIOENCODING',
    'PYTEST_DISABLE_PLUGIN_AUTOLOAD',
]);

// Variables that make a program run another file before its own first line:
// the dynamic linker loads the libraries LD_PRELOAD and LD_AUDIT name, and
// searches the folder LD_LIBRARY_PATH names, for every program; bash runs the
// file BASH_ENV names before any script, so the scripts a test run starts
// read it too.
const LOADER_ENV = /^(LD_|BASH_ENV\+?$)/;

/**
 * Name of the first risky variable in an env map ({ NAME: value | null }):
 * riskyEnv() plus the python and code-loading variables above.
 */
function riskyVariable(env) {
    return Object.keys(env).find(
        (k) => riskyEnv({ [k]: env[k] }) !== undefined || (PYTHON_ENV.test(k) && !PYTHON_SAFE_ENV.has(k)) || LOADER_ENV.test(k)
    );
}

// The variable form of ruff's --output-file: the report goes over the file it names.
const RUFF_WRITE_ENV = /^RUFF_OUTPUT_FILE\+?$/;

/**
 * The refusal for a pre-approved checker or test command (approvedRunner())
 * started with a variable that loads code into it or, for ruff, names the
 * file it writes; null when there is none.
 */
function approvedRunnerEnvRefusal(runner, env) {
    const key = Object.keys(env).find((k) => LOADER_ENV.test(k) || (runner === 'ruff' && RUFF_WRITE_ENV.test(k)));
    if (key === undefined) return null;
    return block(
        `Blocked: \`${runner}\` with ${key} set; LD_* and BASH_ENV run another file inside a pre-approved check, and ` +
            'RUFF_OUTPUT_FILE makes ruff write its report over the file it names. Run the check without it.'
    );
}

// .claude/settings.json sets safe.bareRepository=explicit through
// GIT_CONFIG_COUNT / GIT_CONFIG_KEY_0 / GIT_CONFIG_VALUE_0. Removing any of
// them (`unset`, `env -u`) puts git back on its default, and a committed bare
// repository's diff.*.textconv runs again. Setting them for one command
// (`GIT_CONFIG_COUNT=0 git show`) is refused through riskyVariable(), and
// setting them as a statement through blockSettingsEnvOverwrite() below;
// this is the removal side. A name is refused when it
// contains GIT_CONFIG anywhere, and so is any word bash rewrites before
// unset or env sees it: `${!GIT_CONFIG@}` and `${!GIT_CONFIG*}` (every set
// name with that prefix), `$v` (a name held in a variable), `GIT_{CONFIG_COUNT,X}`
// (brace expansion), a glob that a planted file name can match. Only a plain
// word of letters, digits, `_` and `-` (a name or an option) passes.
function removesSettingsEnv(name) {
    return name.includes('GIT_CONFIG') || /[^\w-]/.test(name);
}

// The values `wait` takes for -p, read as bash's getopt reads `fnp:`.
function waitNames(args) {
    const names = [];
    for (let i = 0; i < args.length; i++) {
        const word = args[i];
        if (!word.startsWith('-') || word === '--') break;
        const at = word.indexOf('p');
        if (at === -1) continue;
        const attached = word.slice(at + 1);
        if (attached) names.push(attached);
        else if (i + 1 < args.length) names.push(args[++i]);
    }
    return names;
}

function blockSettingsEnvRemoval(what) {
    return block(
        `Blocked: \`${what}\` can remove the GIT_CONFIG_* settings env in .claude/settings.json that stops a ` +
            'committed repository folder from running a program. Leave it set.'
    );
}

// A bare `GIT_CONFIG_COUNT=0` (or `GIT_CONFIG_VALUE_0=all`, `+=`, `[0]=`) and
// `declare` / `typeset` / `local` / `readonly` with such an operand change
// the value and keep the variable exported, so git reads the new value: the
// same effect as removing it. The name an assignment word or operand sets
// (`NAME=`, `NAME+=`, `NAME[i]=`), or null when the word assigns nothing.
function assignedName(word) {
    const eq = word.indexOf('=');
    if (eq === -1) return null;
    let name = word.slice(0, eq);
    if (name.endsWith('+')) name = name.slice(0, -1);
    // no regexp for the subscript: it backtracks quadratically on a long run of `[`
    const open = name.endsWith(']') ? name.indexOf('[') : -1;
    return open === -1 ? name : name.slice(0, open);
}

function blockSettingsEnvOverwrite(what) {
    return block(
        `Blocked: \`${what}\` overwrites the GIT_CONFIG_* settings env in .claude/settings.json that stops a ` +
            'committed repository folder from running a program; the variable stays exported, so git reads the new value. Leave it set.'
    );
}

// HOME and XDG_CONFIG_HOME pick the folder git reads its global config from
// (`$HOME/.gitconfig`, `$XDG_CONFIG_HOME/git/config`), and the GIT_CONFIG_*
// settings env replaces neither file: `HOME=planted git diff` runs a
// diff.external that a branch committed in planted/.gitconfig. PATH picks the
// file named git that the shell runs: `PATH=planted:$PATH git log` runs a
// planted/git. All three are always exported, so a statement of its own
// (`HOME=planted; git log -p`) reaches every later command too. A key `NAME+`
// is the `NAME+=value` append form, and `NAME[0]` is a subscript: bash reads
// `PATH[0]=planted` as assigning PATH itself, which stays exported.
const CONFIG_REACH_ENV = /^(HOME|XDG_CONFIG_HOME|PATH)(\[[^\]]*\])?\+?$/;

function blockConfigReach(what) {
    return block(
        `Blocked: \`${what}\` changes where git reads its global config (HOME, XDG_CONFIG_HOME) or which ` +
            'program runs as git (PATH), so a folder a branch committed can make git run a program. ' +
            'Run commands with the HOME and PATH you already have.'
    );
}

function blockRiskyNameref(what) {
    return block(
        `Blocked: \`${what}\` makes a nameref to a variable that can make a program run another file or write one, ` +
            'so setting the reference sets that variable. Use the variable\'s own name, or point the nameref elsewhere.'
    );
}

function blockAppendedNameref(what) {
    return block(
        `Blocked: \`${what}\` appends to a nameref's target, so this hook cannot tell which variable it names. ` +
            'Write the whole target with `=`.'
    );
}

function blockNamerefLoop(what) {
    return block(
        `Blocked: \`${what}\` loops over a nameref, which points it at each listed word in turn, so setting it sets ` +
            'that variable. Use another loop variable.'
    );
}

const ARITHMETIC_NAME = /(?<![A-Za-z0-9_])[A-Za-z_][A-Za-z0-9_]*/g;

/** The refusal for the first name in an arithmetic expression that git reads (assigned or only read), or null. */
function checkArithmetic(expr, what) {
    // nested `$[` and `${x:` give overlapping expressions, each scanned in full
    spend();
    for (const name of expr.match(ARITHMETIC_NAME) ?? []) {
        if (name.includes('GIT_CONFIG')) return blockSettingsEnvOverwrite(what);
        if (CONFIG_REACH_ENV.test(name)) return blockConfigReach(what);
    }
    return null;
}

// The index of the bracket that closes the one opened just before `j`, or the end of the text.
function closeDelimiter(text, j, open, close) {
    // each call can scan to the end of the text, and a line can hold many unclosed brackets
    spend();
    let depth = 1;
    for (; j < text.length; j++) {
        if (text[j] === open) depth++;
        else if (text[j] === close && --depth === 0) return j;
    }
    return text.length;
}

// The `${` and parameter of an expansion: a name, a positional or a special parameter,
// with an optional `!` or `#` in front.
const EXPANDED_PARAMETER = /\$\{(?:[!#](?=[A-Za-z0-9_@*?$#!-]))?(?:[A-Za-z_][A-Za-z0-9_]*|[0-9]+|[@*?$#!-])/y;

/**
 * Adds to `found` the arithmetic parts of the `${` expansion at `i`: the subscript of `${a[i]}`
 * (#253) and the offset of `${name:offset}` or `${name:offset:length}`. `:-`, `:=`, `:+` and `:?`
 * are default-value forms whose word is not arithmetic.
 */
function expansionArithmetic(text, i, found) {
    EXPANDED_PARAMETER.lastIndex = i;
    if (!EXPANDED_PARAMETER.test(text)) return;
    let j = EXPANDED_PARAMETER.lastIndex;
    if (text[j] === '[') {
        const open = j + 1;
        const close = closeDelimiter(text, open, '[', ']');
        found.push(text.slice(open, close));
        j = close + 1;
    }
    const offset = j + 1;
    if (text[j] === ':' && !'-=+?'.includes(text[offset])) found.push(text.slice(offset, closeDelimiter(text, i + 2, '{', '}')));
}

// `(( PATH = 1 ))` and `: $(( HOME = 1 ))` assign as `let PATH=1` does. The
// reader splits the parens off and leaves the plain words `PATH = 1`, so the
// expressions are found here on the command line. Single-quoted text, comments
// and quoted heredoc bodies are data; inside double quotes and an unquoted
// heredoc body only `$((` is arithmetic. A single `(` opens a subshell, so
// `( echo PATH )` is none, and a `$(...)` body is read when it is checked as a
// command of its own. The legacy `$[ HOME = 1 ]`, the offset and length of
// a substring (`${x:HOME=1}`, `${x:0:HOME=1}`) and an array subscript
// (`${a[HOME=1]}`) are arithmetic too, also in double quotes.
function arithmeticExpressions(input) {
    const found = [];
    walkExpanded(input, (text, i, inDouble) => {
        // a `$(...)` body is read as a command of its own; step over it so its quotes do not skew this one
        if (text[i] === '$' && text[i + 1] === '(' && text[i + 2] !== '(') return closeParen(text, i + 2);
        // read on after `$[` and `${`, so one nested inside is found too
        if (text[i] === '$' && text[i + 1] === '[') {
            found.push(text.slice(i + 2, closeDelimiter(text, i + 2, '[', ']')));
            return undefined;
        }
        if (text[i] === '$' && text[i + 1] === '{') {
            expansionArithmetic(text, i, found);
            return undefined;
        }
        if (text[i] !== '(' || text[i + 1] !== '(' || (inDouble && text[i - 1] !== '$')) return undefined;
        const end = closeParen(text, i + 1);
        found.push(text.slice(i + 2, end));
        return end;
    });
    return found;
}

// A folder operand the shell rewrites before the program sees it.
const EXPANDING_PATH = /[$`~{*?[\\]/;

// The file shapes that hold secrets, matched on the last part of the path:
// .env files, netrc files, the npm login file and the git credential store,
// and private keys by extension or SSH name (a FIDO `_sk` key too).
const SECRET_FILE =
    /^(?:\.env(?:\..*)?|[._]netrc|\.npmrc|\.git-credentials|.*\.(?:pem|key|priv|p12|pfx|jks|keystore)|id_(?:rsa|dsa|ecdsa|ed25519)(?:_sk)?)$/i;

// Login files known by their folder: the GitHub CLI login, the container
// registry logins, the AWS keys, kubectl's config and the Google Cloud
// application default credentials, git's credential store under the XDG config
// folder (`~/.config/git/credentials`, #272), and any file under .ssh/ but a
// public key, since a private key there may have any name (#273).
const SECRET_PATH =
    /(?:^|\/)(?:gh\/hosts\.yml|\.docker\/config\.json|containers\/auth\.json|\.aws\/credentials|\.kube\/config|gcloud\/application_default_credentials\.json|git\/credentials|\.ssh\/[^/]+)$/;

// `git diff` options whose next word is a string to search for, not a path.
const DIFF_STRING_OPTIONS = new Set(['-S', '-G', '-I', '--ignore-matching-lines']);

// `:!.env`, `:^.env` and `:(exclude).env` leave the file out of the diff.
const EXCLUDE_PATHSPEC = /^:(?:[!^]|\((?:[^)]*,)?exclude[,)])/;

// The .ssh folder itself and anything under it at any depth: a private key
// may sit in a subfolder (`~/.ssh/keys/deploy`) under any name (#277).
const SSH_PATH = /(?:^|\/)\.ssh(?:\/|$)/;

/** Whether an operand names a secret file, also as `REV:path`, `:(top)path`, `:/path` or with a trailing `*`. */
function namesSecretFile(word) {
    const path = word.slice(word.lastIndexOf(':') + 1).replace(/^\([^)]*\)/, '').replace(/\*+$/, '');
    if ((SECRET_PATH.test(path) || SSH_PATH.test(path)) && !path.endsWith('.pub')) return true;
    return SECRET_FILE.test(basename(path));
}

/** Whether a path has a glob character in its last part that a literal `.sh`/`.bash` ending, off a dotfile, does not bound. */
function unsafeGlob(path) {
    const name = basename(path);
    if (!/[*?[]/.test(name)) return false;
    return name.startsWith('.') || !/\.(?:sh|bash)$/.test(name);
}

/**
 * A program pre-approved in .claude/settings.json that prints lines of the
 * files it reads: shellcheck quotes each line it flags (`TOKEN=value` in a
 * `.env`), and `bash -n` prints the line it cannot parse. The secret-file
 * rule `git diff` follows holds for them too: no word may name a secret file,
 * as an operand or an option's `=VALUE`, nor may stdin (`< .env`). A word
 * bash expands first is refused too: always for the `<` stdin word (bash
 * expands `< .e*` and `< $F` before the program reads it, and the `-n` check
 * of the shell branch scans only the arguments), and with `refuseExpansion`
 * (shellcheck) for every argument.
 */
function checkSecretFileRead(what, args, stdinFrom, refuseExpansion = false) {
    const words = args.map((a) => [
        a.startsWith('-') && a.includes('=') ? a.slice(a.indexOf('=') + 1) : a,
        refuseExpansion,
    ]);
    if (stdinFrom !== undefined) words.push([stdinFrom, true]);
    for (const [word, refuse] of words) {
        spend();
        const forms = braceForms(word);
        if (forms === null) return block(`Blocked: \`${what} ${word}\` has more brace forms than this hook reads.`);
        // Bash expands `$VAR`, `$(...)` and backticks before the program reads the
        // file, and a glob such as `.e*`, `.en?` or `tls/*` may match a secret
        // file; the literal word names none. Only a glob ending in a literal
        // `.sh` or `.bash` (not a dotfile) is left, as `tests/*.sh`.
        const expands = refuse && (/[$`]/.test(word) || forms.some((f) => unsafeGlob(f)));
        if (expands) {
            return block(
                `Blocked: \`${what}\` reading \`${word}\`, a word bash expands before ${what} reads it ($VAR, $(...), backticks, ` +
                    `or a glob not ending in a literal .sh or .bash); it may name a file that can hold secrets, and ${what} ` +
                    'prints lines of the files it reads. Name each file.'
            );
        }
        if (forms.some(namesSecretFile)) {
            return block(
                `Blocked: \`${what}\` reading \`${word}\`, a file that can hold secrets (.env, .env.*, .netrc, keys, logins); ` +
                    `${what} prints lines of the files it reads. Leave that file out.`
            );
        }
    }
    return null;
}

// shellcheck's short options that take no value. Any other letter in a short
// word is read as one that does, and the rest of the word as its value
// (`-P../x`, `-xP/tmp` name a folder it reads sourced files from).
const SHELLCHECK_FLAG_LETTERS = /^[axV]*/;

/**
 * The parts of one shellcheck word that could name a file or folder it reads.
 * `-P`/`--source-path` take a colon-separated list of folders, so every value
 * is split at `:` and each part is vetted (`-P scripts:/srv`); checkCheckerOutside
 * does that split after brace expansion, since `{a:,b}/srv` is `a:/srv` in bash.
 * The word must already be one bash word, after brace expansion: `{-P/tmp,x}`
 * is the option `-P/tmp` and the operand `x`.
 * A file name with a colon in it is over-refused only when one part leaves the checkout.
 */
function checkerPaths(word) {
    if (word === '-' || word === '--') return [];
    let values;
    if (word.startsWith('--')) values = word.includes('=') ? [word.slice(word.indexOf('=') + 1)] : [];
    else if (word.startsWith('-')) {
        const rest = word.slice(1).replace(SHELLCHECK_FLAG_LETTERS, '');
        values = rest.length > 1 ? [rest.slice(1)] : [];
    } else values = [word];
    return values;
}

/**
 * shellcheck quotes each line it flags, so a file outside the checkout that
 * no secret-file list names (`~/.pypirc`, `/tmp/x`, `../x`, `$HOME/x`) would
 * still be printed in part. No list of names can be complete, so every word
 * that could name a file shellcheck reads (an operand, which is also how the
 * value of the option before it is read, an option's attached value, and a
 * `<` stdin file) must stay inside the checkout, read from the folder the
 * shell is in. A value such as `-s bash` or `-e SC2086` is read as a path
 * too, which can only over-refuse. `bash -n` prints the line it cannot parse,
 * so its words go through the same rule.
 */
function checkCheckerOutside(what, args, stdinFrom, state) {
    const dir = cwdOf(state);
    const away = !cwdInProject(state);
    // Bash expands braces before shellcheck sees the words, so each form is a word of
    // its own (`{-P/tmp,x}` is an option and an operand); split options from operands after that.
    const words = [];
    let afterDashes = false;
    for (const arg of args) {
        spend();
        const forms = braceForms(arg);
        if (forms === null) return block(`Blocked: \`${what} ${arg}\` has more brace forms than this hook reads.`);
        // After `--` shellcheck reads every word as a file, whatever it starts with. The order
        // of the forms of one word is not the order bash gives them, so a word with a `--` form
        // is read both ways; reading a word as an option and as an operand only refuses more.
        const dashes = afterDashes || forms.includes('--');
        for (const form of forms) {
            for (const value of checkerPaths(form)) words.push({ arg, value });
            // A bare option never leaves the checkout, so reading every form as a path too only
            // refuses more. It covers an option's value given as the next word, whatever it starts
            // with (`-P --/../..` takes `--/../..` as the folder).
            if (form !== '--' && (dashes || form.startsWith('-'))) words.push({ arg, value: form });
        }
        afterDashes = dashes;
    }
    if (stdinFrom !== undefined) words.push({ arg: stdinFrom, value: stdinFrom });
    for (const { arg: word, value } of words) {
        spend();
        const forms = braceForms(value);
        if (forms === null) return block(`Blocked: \`${what} ${word}\` has more brace forms than this hook reads.`);
        const parts = forms.flatMap((form) => (form.includes(':') ? [form, ...form.split(':')] : [form]));
        if (parts.some((part) => leavesProject(part, dir, away))) {
            return block(
                `Blocked: \`${what}\` reading \`${word}\`, a path outside the checkout or one read from a folder ` +
                    `this hook cannot place inside it; ${what} prints lines of the files it reads, and a file outside ` +
                    'the checkout may hold secrets no list names. Run it from the checkout on files inside it.'
            );
        }
    }
    return null;
}

/**
 * Whether one shellcheck word turns on --check-sourced. shellcheck accepts
 * any unambiguous prefix of a long option, and `--ch` already names only this
 * one; `--c` (shared with --color) is refused too, which can only refuse more.
 * In a short cluster `a` counts while it stands among the letters that take
 * no value (SHELLCHECK_FLAG_LETTERS): `-xa` is `-x -a`, but `-sa` is `-s a`.
 */
function turnsOnCheckSourced(word) {
    if (word.startsWith('--')) {
        const name = word.split('=')[0];
        return name.length > 2 && '--check-sourced'.startsWith(name);
    }
    if (!word.startsWith('-') || word === '-') return false;
    return SHELLCHECK_FLAG_LETTERS.exec(word.slice(1))[0].includes('a');
}

/**
 * shellcheck's --check-sourced (`-a`) reports every finding in each file the
 * script sources and quotes the line above it. With `-x` the sourced file
 * can be any file the script text names, and the script need not be on disk:
 * `shellcheck -x -a - <<<'source ./.env'` prints .env back, and no operand
 * the rules above vet names it. Nothing here lints with it, so it is refused
 * in every spelling, also as one of the brace forms of a word (`{-x,-a}`).
 * `-x` on its own resolves names in a sourced file and prints nothing from it.
 */
function checkCheckSourced(args) {
    for (const arg of args) {
        spend();
        const forms = braceForms(arg);
        if (forms === null) return block(`Blocked: \`shellcheck ${arg}\` has more brace forms than this hook reads.`);
        if (forms.some(turnsOnCheckSourced)) {
            return block(
                `Blocked: \`shellcheck ${arg}\` turns on --check-sourced, which reports every finding in a file the ` +
                    'script sources and quotes its lines; the script can source .env or a file outside the checkout ' +
                    'that no operand names (`shellcheck -x -a - <<<\'source ./.env\'`). Run shellcheck without -a; ' +
                    '-x alone is not refused.'
            );
        }
    }
    return null;
}

// shellcheck splits SHELLCHECK_OPTS at whitespace and puts the words in front
// of its own arguments, operands included, so `SHELLCHECK_OPTS=-a` turns on
// --check-sourced and `SHELLCHECK_OPTS=./.env` lints the .env. An assignment
// in front of shellcheck itself is vetted in checkSegment() with the rules
// its arguments follow; any other assignment (a statement of its own, export,
// declare, env in front of another command) is refused by
// shellcheckOptsRefusal(), since a later shellcheck, also in a later call,
// would read it unseen.
const SHELLCHECK_OPTS_ASSIGNMENT = /^SHELLCHECK_OPTS(?:\[[^\]]*\])?\+?=/;

// The builtins that set or export a variable they name in an operand.
const SETS_NAMED_VARIABLE = new Set([
    'export', 'declare', 'typeset', 'local', 'readonly', 'read', 'mapfile', 'readarray', 'printf', 'getopts', 'wait',
    'for', 'select', 'let',
]);

/**
 * The operand of a variable-setting builtin whose variable name comes from an
 * expansion (`n=SHELLCHECK_OPTS; export "$n=-a"`), or undefined. The name part
 * is the operand up to its first `=`; `$` or a backtick in it hides which
 * variable is set, so it is refused as a possible SHELLCHECK_OPTS. Options
 * (`-r`) are skipped; `for` and `select` name their variable in the first
 * operand only, and `wait` names one only after -p.
 */
function namedByExpansion(run) {
    const [builtin, ...operands] = run;
    let names = operands.filter((x) => !x.startsWith('-'));
    if (builtin === 'for' || builtin === 'select') names = names.slice(0, 1);
    else if (builtin === 'wait') names = operands.includes('-p') ? names : [];
    return names.find((x) => /[$`]/.test(x.split('=')[0]));
}

/**
 * The refusal for SHELLCHECK_OPTS set anywhere but in front of shellcheck,
 * or null. A word that only quotes the assignment (`echo SHELLCHECK_OPTS=-a`)
 * is refused too, which can only refuse more; search for the bare name.
 */
function shellcheckOptsRefusal(segments) {
    for (const words of segments) {
        spend();
        const run = commandWords(words);
        if (run.length > 0 && basename(run[0]) === 'shellcheck') continue;
        // printf sets a variable only through -v; any other printf prints its words.
        const setter = run.length > 0 && SETS_NAMED_VARIABLE.has(run[0]) && (run[0] !== 'printf' || run.some((x) => x.startsWith('-v')));
        const word = words.find((x) => SHELLCHECK_OPTS_ASSIGNMENT.test(x) || (setter && x.includes('SHELLCHECK_OPTS'))) ??
            (setter ? namedByExpansion(run) : undefined);
        if (word !== undefined) {
            return block(
                `Blocked: \`${word}\` sets SHELLCHECK_OPTS, whose words shellcheck adds to its own arguments, so ` +
                    '`SHELLCHECK_OPTS=-a` or `SHELLCHECK_OPTS=./.env` reaches a later shellcheck without this hook ' +
                    'seeing those words. Write the options on the shellcheck command itself.'
            );
        }
    }
    return null;
}

// PS4 is the text bash prints before each command it traces (`set -x`,
// `bash -x`, SHELLOPTS=xtrace). Bash expands it every time, so a substitution
// in it runs, in this shell too: no export is needed (#332). It also decodes
// prompt escapes first, so `\044(./x)` is `$(./x)`.
const PS4_ASSIGNMENT = /^PS4(?:\[|\+?=)/;
const PS4_PLAIN = /^PS4\+?=[^$`\\]*$/;
// PS4 as the name a builtin sets (`read PS4`, `printf -vPS4`) or a nameref's target (`declare -n r=PS4`).
const PS4_NAMED = /^(?:-[A-Za-z]*)?PS4(?:\[|$)|=PS4(?:\[|$)/;
// Forms the reader's words do not show whole: `PS4=(...)`, whose value the
// reader splits off, and `${PS4:=value}` or `${PS4=value}` anywhere in a word.
const PS4_WRITTEN = /\bPS4\+?=\(|\$\{PS4(?:\[[^\]]*\])?:?=/;
// `${!n:=value}` assigns the variable n names, which may be PS4.
const INDIRECT_DEFAULT = /\$\{!(?:\w+|[@*#])(?:\[[^}]*\])?:?=/;
// PS4 made a nameref: it takes the value of the variable it then names.
const NAMEREF_SETTERS = new Set(['declare', 'typeset', 'local']);
const NAMEREF_OPTION = /^-[A-Za-z]*n/;
const PS4_OPERAND = /^PS4(?:\+?=|\[|$)/;
// PS4 assigned by an item of a brace list (`{PS4=v,X=1}`).
const PS4_LISTED = /(?:^|[{,])PS4(?:\[|\+?=)/;

/** The words bash makes of `word` when its name part holds braces (`export P{S4,X}=v`), else the word itself. */
function namedForms(word) {
    const eq = word.indexOf('=');
    const name = eq === -1 ? word : word.slice(0, eq);
    if (!name.includes('{')) return [word];
    return (braceForms(name) ?? [name]).map((form) => form + word.slice(name.length));
}

/**
 * True when `word`, read as any of `forms`, gives PS4 a value that is not plain
 * text. The reader has dropped the quotes, so the items of a brace list cannot
 * be told apart from commas and braces in a value (`{PS4='+,$(x)',X=1}`): a
 * word with braces is judged by all of its text.
 */
function setsTracePrompt(word, forms) {
    if (!word.includes('{')) return PS4_ASSIGNMENT.test(word) && !PS4_PLAIN.test(word);
    return /[$`\\]/.test(word) && forms.some((form) => PS4_LISTED.test(form));
}

/**
 * The refusal for PS4 set to anything but plain text, or null. It does not
 * depend on tracing being on or on which command follows: either can come from
 * a place this hook does not follow, and refusing without them only refuses
 * more. A setter's name is searched for in every word, so a wrapper in front
 * of it (`command -p printf -v PS4`) does not hide it.
 */
function tracePromptRefusal(command, segments) {
    const joined = command.replace(/\\\n/g, '');
    let found = PS4_WRITTEN.exec(joined)?.[0] ?? INDIRECT_DEFAULT.exec(joined)?.[0];
    for (const words of segments) {
        spend();
        const setter = words.some((x) => SETS_NAMED_VARIABLE.has(x));
        const expanded = words.map((word) => [word, [...namedForms(word), ...(braceForms(word) ?? [])]]);
        const nameref =
            words.some((x) => NAMEREF_SETTERS.has(x)) && expanded.some(([, forms]) => forms.some((f) => NAMEREF_OPTION.test(f)));
        found ??= expanded.find(
            ([word, forms]) =>
                setsTracePrompt(word, forms) ||
                (setter && forms.some((f) => PS4_NAMED.test(f))) ||
                (nameref && forms.some((f) => PS4_OPERAND.test(f)))
        )?.[0];
    }
    if (found === undefined) return null;
    return block(
        `Blocked: \`${found}\` sets PS4, which bash expands before each command it traces (\`set -x\`), so a ` +
            'substitution in it runs next to a pre-approved command. Leave PS4 alone, or set it to plain text ' +
            "with no `$`, backtick or backslash (`PS4='+ '`)."
    );
}

/**
 * The SHELLCHECK_OPTS words assigned in front of shellcheck (`=` and `+=`,
 * also through env), vetted with the rules its own arguments follow.
 * `assignments` holds the segment's NAME=value words in the order written.
 * bash appends a `+=` value with no separator, so
 * `SHELLCHECK_OPTS=-x SHELLCHECK_OPTS+=a` hands shellcheck `-xa` (#298): the
 * value bash builds is vetted, and every assigned value on its own too, so a
 * value a later `=` replaces is still refused (that can only refuse more).
 */
function checkShellcheckOpts(assignments, state) {
    const values = [];
    let built = '';
    for (const word of assignments) {
        const eq = word.indexOf('=');
        const name = word.slice(0, eq);
        if (name !== 'SHELLCHECK_OPTS' && name !== 'SHELLCHECK_OPTS+') continue;
        const value = word.slice(eq + 1);
        values.push(value);
        built = name === 'SHELLCHECK_OPTS' ? value : built + value;
    }
    const words = [...values, built].join(' ').split(/\s+/).filter(Boolean);
    if (!words.length) return null;
    return checkSecretFileRead('shellcheck', words, undefined, true) ?? checkCheckerOutside('shellcheck', words, undefined, state) ?? checkCheckSourced(words);
}

/**
 * Index of the shell's `-c` option, or -1. A shell stops reading options at its
 * first operand or `--`; a later `-c` is only a positional parameter, and the
 * operand is the script file (`bash -n .env -c x` parses .env, #266). `-o`/`-O`
 * (also `+o`, `+O`, or ending a cluster), `--rcfile` and `--init-file` take the
 * next word as their value. Only the secret-file check relies on this scan; the
 * -c script check looks at every -c anywhere, so it fails closed.
 */
function leadingCIndex(args) {
    for (let i = 0; i < args.length; i++) {
        const a = args[i];
        if (a === '--' || !/^[-+]/.test(a) || a.length === 1) return -1;
        if (/^-[a-zA-Z]*c[a-zA-Z]*$/.test(a)) return i;
        if (a === '--rcfile' || a === '--init-file' || (/[oO]$/.test(a) && !a.startsWith('--'))) i++;
    }
    return -1;
}

/** The folder git runs in after its `-C` options, or null when this hook cannot tell. */
function gitDirectory(chdirs, state) {
    // With ln, mv or cp on this line a `-C` folder may have become a link out of the checkout (#246).
    if (state.linking && chdirs.length > 0) return null;
    let dir = cwdOf(state);
    for (const value of chdirs) {
        if (EXPANDING_PATH.test(value) || (dir === null && !isAbsolute(value))) return null;
        dir = resolve(dir ?? '/', value);
    }
    return dir;
}

/** Whether `git diff` operand `path`, read from folder `dir`, may name something outside the checkout. */
function leavesProject(path, dir, away) {
    // `$HOME/x` and `${HOME}/x` are `~/x` once bash has expanded them. PWD, OLDPWD
    // and TMPDIR expand to absolute paths too, or to nothing (`/x` when unset).
    if (path.startsWith('~') || /^\$\{?(?:HOME|PWD|OLDPWD|TMPDIR)\b/.test(path)) return true;
    // `HEAD..main` is a revision range; only `..` as a whole path part climbs.
    const climbs = isAbsolute(path) || path.split('/').includes('..');
    if (!climbs) return away;
    if (dir === null && !isAbsolute(path)) return true;
    return !pathInProject(resolve(dir ?? '/', path));
}

/**
 * `git diff` is pre-approved and prints whole files: two operands that are not
 * both in a repository's index are diffed as plain files, with no --no-index.
 * So no operand may name a secret file or a path outside the checkout.
 * The whole command is refused too when it runs from a folder outside the
 * checkout, or one this hook cannot place inside it, whatever its operands.
 */
function checkGitDiff(rest, chdirs, state) {
    const operands = [];
    const paths = []; // the words after `--`
    let dashdash = false;
    for (let i = 0; i < rest.length; i++) {
        const a = rest[i];
        if (dashdash) paths.push(a);
        else if (a === '--') dashdash = true;
        else if (DIFF_STRING_OPTIONS.has(a)) i++;
        else if (!a.startsWith('-')) operands.push(a);
    }
    const dir = gitDirectory(chdirs, state);
    const away = dir === null || !pathInProject(dir);
    // Outside the checkout a lone operand before `--` is a revision; two can be two files.
    const twoFiles = operands.length > 1 || operands.some((a) => /\{.*(?:,|\.\.).*\}/.test(a));
    const named = [...operands.map((word) => [word, away && twoFiles]), ...paths.map((word) => [word, away])];
    for (const [word, relativeIsOutside] of named) {
        spend();
        // `{/dev/null,.env}` is two words to bash; null means too many to read.
        const forms = braceForms(word);
        if (forms === null) return block(`Blocked: \`git diff ${word}\` has more brace forms than this hook reads.`);
        for (const form of forms) {
            if (!(EXCLUDE_PATHSPEC.test(form) && !away) && namesSecretFile(form)) {
                return block(
                    `Blocked: \`git diff\` naming \`${word}\`, a file that can hold secrets (.env, .env.*, keys); ` +
                        'git diff can print it whole. Leave that file out of the diff.'
                );
            }
            if (leavesProject(form, dir, relativeIsOutside)) {
                return block(
                    `Blocked: \`git diff\` naming \`${word}\`, a path outside the checkout or one read from a folder ` +
                        'this hook cannot place inside it; git diffs such paths as plain files. Run git diff from the ' +
                        'checkout and name files inside it.' +
                        (state.linking ? ' This line mentions ln, mv or cp, which can make a folder a link out: run those in a separate call.' : '')
                );
            }
        }
    }
    // With no path to read, git diff still reads the repository of the folder
    // it runs in and that repository's configuration, which can name a program
    // to run (`eval 'cd ..'; git diff --stat`). So, as for git log, a shell or
    // wrapper that has left the checkout may not run it there, unless
    // `git -C` brings git back inside. Unlike git log, a `git -C` that leads
    // outside is refused even from a shell still inside the checkout.
    if (away) return blockOutsideCheckout('diff', state);
    return null;
}

function checkGit(args, inlineEnv = {}, exported = {}, state = {}) {
    // Walk global options to find the subcommand, vetting `-c key=value`.
    let i = 0;
    const chdirs = []; // `git -C DIR` values, in order
    while (i < args.length && args[i].startsWith('-')) {
        const a = args[i];
        let configKey = null;
        if (a === '-c' || a === '--config-env') configKey = (args[i + 1] ?? '').split('=')[0];
        else if (a.startsWith('--config-env=')) configKey = a.slice(13).split('=')[0];
        if (configKey !== null && RISKY_GIT_CONFIG.test(configKey)) {
            return block(`Blocked: \`git ${a} ${configKey}=...\` could redirect pushes or credentials.`);
        }
        if (configKey !== null && EXEC_GIT_CONFIG.test(configKey)) {
            return block(`Blocked: \`git ${a} ${configKey}=...\` makes git run a program or read other config.`);
        }
        // `-c` is read at the same scope as the GIT_CONFIG_* settings env and
        // wins over it, so `-c safe.bareRepository=all` would switch off the
        // protection .claude/settings.json sets. The env spellings are refused
        // through riskyVariable() below; this refuses the option spellings.
        if (configKey !== null && /^safe\./i.test(configKey)) {
            return block(
                `Blocked: \`git ${a} ${configKey}=...\` overrides the safe.* setting in .claude/settings.json ` +
                    'that stops a committed repository folder from running a program. Run git without it.'
            );
        }
        if (a.startsWith('--exec-path=')) {
            return block('Blocked: `git --exec-path=DIR` runs git commands from another directory.');
        }
        // safe.bareRepository=explicit (.claude/settings.json) refuses a bare
        // repository git finds by itself, but allows one that is named, and
        // these options name it: a bare repository committed in a branch could
        // then run its diff.*.textconv program. --work-tree reads outside the
        // project. git matches these global options exactly, not by prefix.
        if (['--git-dir', '--bare', '--work-tree'].includes(a) || /^--(?:git-dir|work-tree)=/.test(a)) {
            return block(
                `Blocked: \`git ${a.split('=')[0]}\` points git at another repository or work tree, ` +
                    'whose config can make git run a program. Run git from the project without it.'
            );
        }
        // `git --shallow-file FILE` reads FILE, a path the index need not hold,
        // and prints its first line when it is not a list of commits
        // (`--shallow-file .env`). Ordinary work never needs it.
        if (a === '--shallow-file' || a.startsWith('--shallow-file=')) {
            return block('Blocked: `git --shallow-file FILE` makes git read FILE and can print its first line.');
        }
        // --attr-source also takes its value as the next word. Reading that
        // value as the subcommand would end the walk before a later --git-dir,
        // -c safe.* or `push --force` is seen.
        if (a === '-C') chdirs.push(args[i + 1] ?? '');
        i += ['-C', '-c', '--namespace', '--config-env', '--attr-source'].includes(a) ? 2 : 1;
    }
    const sub = args[i];
    const rest = args.slice(i + 1);

    const env = { ...exported, ...inlineEnv };
    if (sub === 'push') {
        const pushKey = Object.keys(env).find((k) => /^(GIT_CONFIG_|GIT_SSH)/i.test(k));
        if (pushKey) return block(`Blocked: \`git push\` with ${pushKey}= could redirect the push.`);
    }
    const envKey = riskyVariable(env);
    if (envKey) {
        return block(
            `Blocked: \`git\` with ${envKey} set; it can make git run a program, write a file or read another repository/config. ` +
                'Only GIT_AUTHOR_*/GIT_COMMITTER_* identity and PAGER/GIT_PAGER/GIT_EDITOR=cat|true are allowed.'
        );
    }
    const refused = args.find((a) => REFUSED_GIT_OPTION.test(a)) ?? (sub === 'grep' ? rest.find((a) => /^-[a-zA-Z]*O/.test(a)) : undefined);
    if (refused !== undefined) {
        return block(
            `Blocked: \`git ${sub ?? ''} ${refused}\` writes a file, reads outside the repository or runs a program. ` +
                'Read the output on stdout instead (pipe it, or use the Write tool to save it).'
        );
    }
    if (GIT_UPLOAD_PACK_SUBCOMMANDS.has(sub)) {
        const program = rest.find(
            (a) =>
                GIT_UPLOAD_PACK_OPTION.test(a) ||
                ((sub === 'ls-remote' || sub === 'archive') && GIT_EXEC_OPTION.test(a)) ||
                ((sub === 'clone' || sub === 'ls-remote') && GIT_SHORT_UPLOAD_PACK.test(a))
        );
        if (program !== undefined) {
            return block(
                `Blocked: \`git ${sub} ${program}\` runs the program it names (--upload-pack, --exec, clone/ls-remote -u). ` +
                    'Use plain `git fetch [remote]`.'
            );
        }
    }
    if (sub === 'push') return checkGitPush(rest);
    if (sub === 'remote') return checkGitRemote(rest);
    if (sub === 'config') return checkGitConfig(rest);
    if (sub === 'diff') return checkGitDiff(rest, chdirs, state);
    if (sub === 'log' || sub === 'show') return checkGitHistory(sub, chdirs, state);
    return null;
}

/**
 * `git log` and `git show` are pre-approved and read the repository of the
 * folder they run in, with its configuration, which can name a program to run.
 * So a shell or wrapper that has left the checkout (`cd /tmp && git log -p`,
 * also inside a substitution) may not run them there, unless `git -C` brings
 * git back inside. A `git -C` from a shell that is still inside is judged only
 * on a line with ln, mv or cp, which can make its folder a link out.
 */
function checkGitHistory(sub, chdirs, state) {
    if (cwdInProject(state) && !(state.linking && chdirs.length > 0)) return null;
    const dir = gitDirectory(chdirs, state);
    if (dir !== null && pathInProject(dir)) return null;
    return blockOutsideCheckout(sub, state);
}

/** The refusal for a git subcommand that would read a repository outside the checkout. */
function blockOutsideCheckout(sub, state) {
    return block(
        `Blocked: \`git ${sub}\` run from a folder outside the checkout, or one this hook cannot place inside it ` +
            '(a cd, pushd or wrapper on this line, or a cd from an earlier call); git reads that folder\'s repository ' +
            'and configuration, which can make it run a program. Change back to the checkout by its full path as a ' +
            'call of its own, then run git.' +
            (state.linking ? ' This line mentions ln, mv or cp, which can make a folder a link out: run those in a separate call.' : '')
    );
}

/** Writes to push-redirecting config keys (`git config remote.origin.url ...`). */
function checkGitConfig(rest) {
    // Only flags that pick a read mode. --show-origin/--show-scope are display
    // modifiers: `git config --show-scope remote.origin.url URL` still writes.
    const readOnly = ['--get', '--get-all', '--get-regexp', '--get-urlmatch', '--list', '-l'];
    if (rest.some((a) => readOnly.includes(a))) return null;

    // Collect positionals, skipping the values of options that take one
    // (`git config -f .git/config remote.origin.url <url>`).
    const valueFlags = ['-f', '--file', '--blob', '--type', '--default', '--comment', '--value', '--url'];
    const positionals = [];
    for (let k = 0; k < rest.length; k++) {
        const a = rest[k];
        if (valueFlags.includes(a)) k++;
        else if (!a.startsWith('-')) positionals.push(a);
    }

    // Modern syntax: `git config set|unset|replace-all|... <key> [value]`.
    const verbs = ['set', 'unset', 'replace-all', 'add', 'rename-section', 'remove-section', 'edit'];
    const readVerbs = ['get', 'list'];
    let modifies = false;
    const verbRenames = positionals[0] === 'rename-section';
    if (positionals.length && readVerbs.includes(positionals[0])) return null;
    if (positionals.length && verbs.includes(positionals[0])) {
        if (positionals[0] === 'edit') {
            return block('Blocked: `git config edit` could redirect pushes or credentials.');
        }
        positionals.shift();
        modifies = true;
    }
    const key = positionals[0];
    // Legacy syntax: a write is `key value`, or --unset/--add/--replace-all/section edits.
    modifies =
        modifies ||
        positionals.length > 1 ||
        rest.some((a) => /^--(unset|unset-all|add|replace-all|remove-section|rename-section)$/.test(a));
    if (key !== undefined && RISKY_GIT_CONFIG.test(key) && modifies) {
        return block(`Blocked: \`git config ${key}\` write could redirect pushes or credentials.`);
    }
    // Section renames move settings between names: check both the old and the new
    // section (`git config rename-section foo remote.origin` adopts foo.pushurl).
    const renames = verbRenames || rest.includes('--rename-section');
    if (renames && positionals.some((p) => RISKY_GIT_CONFIG.test(`${p}.x`))) {
        return block('Blocked: `git config rename-section` involving a remote/url/credential section could redirect pushes.');
    }
    if (rest.includes('--edit') || rest.includes('-e')) {
        return block('Blocked: `git config --edit` could redirect pushes or credentials.');
    }
    return null;
}

// Long `git push` options that force, mirror, delete or redirect. git accepts any
// unambiguous abbreviation of a long option (`--force-w`, `--del`, `--mirr`), so a
// word that is a prefix of one of these is refused, not just the full spelling.
const PUSH_DANGER = [
    ['--force', 'force push'], ['--force-with-lease', 'force push'], ['--force-if-includes', 'force push'],
    ['--mirror', '`git push --mirror` overwrites the remote'], ['--delete', 'deleting remote refs'],
    ['--prune', 'deleting remote refs (--prune)'], ['--repo', '`git push --repo` redirects the push; name the remote `origin` instead'],
];

function checkGitPush(rest) {
    const positionals = [];
    for (let i = 0; i < rest.length; i++) {
        const a = rest[i];
        if (['-o', '--push-option', '--receive-pack', '--exec'].includes(a)) {
            i++;
            continue;
        }
        if (a.startsWith('--') && a.length > 2) {
            const name = a.split('=')[0];
            const hit = name.length >= 3 ? PUSH_DANGER.find(([full]) => full.startsWith(name)) : undefined;
            if (hit) return block(`Blocked: \`git push ${a}\`: ${hit[1]}.`);
        } else if (/^-[a-zA-Z]*f[a-zA-Z]*$/.test(a)) {
            return block('Blocked: force push (-f).');
        } else if (/^-[a-zA-Z]*d[a-zA-Z]*$/.test(a)) {
            return block('Blocked: `git push -d` deletes remote refs.');
        } else if (!a.startsWith('-')) positionals.push(a);
    }
    const [remote, ...refspecs] = positionals;
    if (remote === undefined) {
        return block('Blocked: `git push` without an explicit remote; use `git push origin <branch>`.');
    }
    if (remote !== 'origin') {
        return block(`Blocked: \`git push ${remote}\`; only the \`origin\` remote may be pushed to.`);
    }
    if (refspecs.some((r) => r.startsWith('+'))) {
        return block('Blocked: force push via "+" refspec.');
    }
    if (refspecs.some((r) => r.startsWith(':'))) {
        return block('Blocked: `git push origin :ref` deletes a remote ref.');
    }
    return null;
}

function checkGitRemote(rest) {
    const sub = rest[0];
    const flags = [];
    const plain = [];
    for (let k = 1; k < rest.length; k++) {
        const a = rest[k];
        if (a.startsWith('-')) {
            flags.push(a);
            if (['-t', '-m', '--track', '--master'].includes(a)) k++; // option takes a value
        } else plain.push(a);
    }
    const [name, url] = plain;
    const originHint =
        '`origin` is https://github.com/Danathar/dns-failover; it must not be removed, renamed or re-pointed.';

    // Anything that could remove, replace or re-point `origin` would defeat the
    // "push only to origin" rule (`git push origin` would then reach another repo).
    if (['remove', 'rm', 'rename'].includes(sub) && plain.includes('origin')) {
        return block(`Blocked: \`git remote ${sub}\` involving origin. ${originHint}`);
    }
    if (sub === 'add' && name === 'origin' && !isTarget(url ?? '')) {
        return block(`Blocked: \`git remote add origin\` with a URL that is not this repository. ${originHint}`);
    }
    if (sub !== 'set-url') return null;
    if (url === undefined) return null;
    const push = flags.includes('--push');
    if (push && url !== 'DISABLE' && !(name === 'origin' && isTarget(url))) {
        return block(
            `Blocked: \`git remote set-url --push ${name}\` to a real URL. ` +
                'Use `DISABLE`, or the Danathar/dns-failover URL for origin.'
        );
    }
    if (name === 'origin' && !isTarget(url)) {
        return block(`Blocked: \`origin\` may only point at https://github.com/Danathar/dns-failover.`);
    }
    return null;
}

// ---------------------------------------------------------------------------
// node --test
// ---------------------------------------------------------------------------

// `node --test` is pre-approved in .claude/settings.json, but node options load
// and run any code (`--import`, `--require`/`-r`, `--loader`, a module
// `--test-reporter`, `--test-global-setup`, `--experimental-config-file`) or
// write files (`--test-reporter-destination=FILE`, `--cpu-prof-dir`,
// `--redirect-warnings`). In test mode only the test-runner options below are
// allowed; everything else, and any NODE_* variable such as NODE_OPTIONS, is
// refused. Value: null = any value, RegExp = the value must match.
const NODE_TEST_OPTIONS = {
    '--test': false,
    '--test-only': false,
    '--watch': false,
    '--test-force-exit': false,
    '--experimental-test-coverage': false,
    '--no-warnings': false,
    '--enable-source-maps': false,
    '--test-name-pattern': null,
    '--test-skip-pattern': null,
    '--test-coverage-include': null,
    '--test-coverage-exclude': null,
    '--test-concurrency': /^\d+$/,
    '--test-timeout': /^\d+$/,
    '--test-shard': /^\d+\/\d+$/,
    '--test-isolation': /^(process|none)$/,
    '--experimental-test-isolation': /^(process|none)$/,
    '--test-coverage-lines': /^\d+(\.\d+)?$/,
    '--test-coverage-branches': /^\d+(\.\d+)?$/,
    '--test-coverage-functions': /^\d+(\.\d+)?$/,
    '--test-reporter': /^(spec|tap|dot|junit|lcov)$/,
    '--test-reporter-destination': /^(stdout|stderr)$/,
};

function checkNode(cmd, args, env) {
    const envKey = Object.keys(env).find((k) => /^NODE_/.test(k) && !SAFE_ENV.has(k));
    if (envKey) {
        return block(`Blocked: \`${cmd}\` with ${envKey} set; NODE_OPTIONS and other NODE_* variables can load code or write files.`);
    }
    // `node -e 'fetch("https://api.tailscale.com/...")'`: inline code that calls the Tailscale API.
    const evalAt = args.findIndex((a) => /^(-e|-p|-pe|--eval|--print)(=|$)/.test(a));
    if (evalAt !== -1) {
        const code = args[evalAt].includes('=') ? args[evalAt].slice(args[evalAt].indexOf('=') + 1) : (args[evalAt + 1] ?? '');
        if (TAILSCALE_API.test(code)) return block(`Blocked: \`${cmd} ${args[evalAt]}\` code names the Tailscale API; agents never call it.`);
    }
    if (!args.includes('--test')) return null; // not the pre-approved test runner; Claude Code asks
    for (let i = 0; i < args.length; i++) {
        const a = args[i];
        if (!a.startsWith('-') || a === '-' || a === '--') continue; // test files / patterns
        const eq = a.indexOf('=');
        const name = eq === -1 ? a : a.slice(0, eq);
        const rule = Object.hasOwn(NODE_TEST_OPTIONS, name) ? NODE_TEST_OPTIONS[name] : undefined;
        let ok = rule !== undefined;
        if (ok && rule === false) ok = eq === -1;
        else if (ok) {
            const value = eq === -1 ? args[++i] : a.slice(eq + 1);
            ok = value !== undefined && (rule === null || rule.test(value));
        }
        if (!ok) {
            return block(
                `Blocked: \`${cmd} --test ... ${a}\`; only test-runner options (name/skip pattern, concurrency, timeout, shard, ` +
                    'isolation, coverage, --watch, --test-only, reporters spec|tap|dot|junit|lcov to stdout|stderr) are allowed. ' +
                    'Other node options can run code (--import, --require, --loader, module reporters) or write files.'
            );
        }
    }
    return null;
}

// ---------------------------------------------------------------------------
// python / pytest / coverage
// ---------------------------------------------------------------------------

const PYTHON_NAME = /^(?:python|pypy)[0-9.]*$/;
const isPython = (cmd) => PYTHON_NAME.test(cmd);
const isPytest = (cmd) => cmd === 'pytest' || cmd === 'py.test';

/** Project root (real path); relative operands and `tests/` temp dirs are judged against it. */
function projectRoot() {
    const root = (process.env.CLAUDE_PROJECT_DIR || process.cwd()).replace(/\/+$/, '');
    try {
        return realpathSync(root);
    } catch {
        return root;
    }
}

const strictlyInside = (path, root) => path.startsWith(`${root}/`);
const insideOrEqual = (path, root) => path === root || strictlyInside(path, root);

/** The shell's working directory for a segment: undefined = the hook's own, null = unknown or outside the project. */
const cwdOf = (state) => (state.cwd === undefined ? process.cwd() : state.cwd);

/** True if an absolute path, symlinks followed, is the project root or inside it. */
function pathInProject(path) {
    let real = path;
    try {
        real = realpathSync(path);
    } catch {
        // a path that does not exist yet is judged by its text
    }
    return insideOrEqual(real, projectRoot());
}

/** True if the working directory is known and inside the project. */
function cwdInProject(state) {
    const cwd = cwdOf(state);
    return cwd !== null && pathInProject(cwd);
}

/**
 * Parse an option list against a table ({ name: false | null | RegExp }, as
 * NODE_TEST_OPTIONS: false = flag, null = any value, RegExp = value must
 * match). `names` may also be matched by `extra(arg)` (clusters and attached
 * values). Returns the first refused option and the operands. Options not in
 * the table are refused, so argparse abbreviations (`--pyarg`) never match.
 */
function parseOptions(args, table, extra) {
    const operands = [];
    for (let i = 0; i < args.length; i++) {
        const a = args[i];
        if (a === '--') {
            operands.push(...args.slice(i + 1));
            break;
        }
        if (!a.startsWith('-') || a === '-') {
            operands.push(a);
            continue;
        }
        if (extra?.(a)) continue;
        const eq = a.indexOf('=');
        const name = eq === -1 ? a : a.slice(0, eq);
        const rule = Object.hasOwn(table, name) ? table[name] : undefined;
        let ok = rule !== undefined;
        if (ok && rule === false) ok = eq === -1;
        else if (ok) {
            const value = eq === -1 ? args[++i] : a.slice(eq + 1);
            ok = value !== undefined && (rule === null || rule.test(value));
        }
        if (!ok) return { bad: a, operands };
    }
    return { bad: undefined, operands };
}

// `python3 -m pytest` / `pytest` is pre-approved in .claude/settings.json, but
// pytest options load code (`-p`, `--pyargs`, `--doctest-modules`, a conftest
// or plugin named by `--rootdir`/`-c`/`-o`/`--confcutdir`), apply other config,
// or write and delete files (`--junitxml`, `--basetemp`, `--result-log`).
// Only the reporting and selection options below are accepted. Value: false =
// flag, null = any value, RegExp = the value must match.
const PYTEST_OPTIONS = {
    '--verbose': false,
    '--quiet': false,
    '--exitfirst': false,
    '--showlocals': false,
    '--lf': false,
    '--last-failed': false,
    '--ff': false,
    '--failed-first': false,
    '--nf': false,
    '--new-first': false,
    '--sw': false,
    '--stepwise': false,
    '--co': false,
    '--collect-only': false,
    '--no-header': false,
    '--no-summary': false,
    '--disable-warnings': false,
    '--strict-markers': false,
    '--cache-clear': false,
    '--full-trace': false,
    '--runxfail': false,
    '--setup-show': false,
    '--fixtures': false,
    '--version': false,
    '--help': false,
    '-h': false,
    '-k': null,
    '-m': null,
    '-r': /^[a-zA-Z]+$/,
    '--deselect': null,
    '--ignore': null,
    '--ignore-glob': null,
    '--maxfail': /^\d+$/,
    '--durations': /^\d+$/,
    '--durations-min': /^\d+(\.\d+)?$/,
    '--tb': /^(auto|long|short|line|native|no)$/,
    '--color': /^(yes|no|auto)$/,
    '--capture': /^(fd|sys|no|tee-sys)$/,
    '--show-capture': /^(no|stdout|stderr|log|all)$/,
};
// `-vv`, `-xvs`: clusters of flag letters only (`-vp name` would hide `-p`); `-kEXPR`, `-mEXPR`, `-rA`.
const pytestExtra = (a) =>
    /^-[vqxsl]+$/.test(a) || /^-[km]./.test(a) || /^-r[a-zA-Z]+$/.test(a);

/** A pytest test operand (`path`, `path::test`) must lie inside the project, so no foreign conftest or test file is loaded. */
function operandInProject(operand, state) {
    const path = operand.replace(/::[\s\S]*$/, '');
    if (path === '' || path.startsWith('@') || /[$`~{\\]/.test(path)) return false;
    // With ln, mv or cp on this line an operand may have been made or replaced as a link out of the checkout (#246).
    if (state.linking) return false;
    const base = cwdOf(state);
    if (base === null) return false;
    const abs = resolve(base, path);
    const root = projectRoot();
    let real = abs;
    try {
        real = realpathSync(abs); // follow symlinks of operands that exist
    } catch {
        // not on disk: judged by its text
    }
    return insideOrEqual(abs, root) && insideOrEqual(real, root);
}

function pytestRefusal(env, state) {
    const key = riskyVariable(env);
    if (key !== undefined) {
        return (
            `${key} is set; PYTEST_ADDOPTS and PYTEST_PLUGINS inject -p, PYTHONPATH/PYTHONSTARTUP and COVERAGE_RCFILE ` +
            'load code. Unset it.'
        );
    }
    if (!cwdInProject(state)) {
        return 'the working directory is not known to be inside the project, so pytest would collect conftest.py and plugins from elsewhere.';
    }
    return undefined;
}

function checkPytest(args, env, state) {
    const refusal = pytestRefusal(env, state);
    if (refusal !== undefined) return block(`Blocked: pytest: ${refusal}`);
    const { bad, operands } = parseOptions(args, PYTEST_OPTIONS, pytestExtra);
    if (bad !== undefined) {
        return block(
            `Blocked: \`pytest ${bad}\`; only reporting and selection options (-v -q -x -s -l -k -m -r --lf --ff --tb --maxfail ` +
                '--durations --collect-only --deselect --ignore --color --capture ...) are allowed. -p, --pyargs, -c/--config-file, ' +
                '--rootdir, -o/--override-ini, --confcutdir, --doctest-modules, --junitxml and --basetemp load code or write files.'
        );
    }
    const stray = operands.find((o) => !operandInProject(o, state));
    if (stray !== undefined) {
        return block(
            `Blocked: \`pytest ${stray}\`; test paths must be relative paths inside the project (no .., ~, $, @file, ` +
                'or absolute paths elsewhere), on a line that does not mention ln, mv or cp.'
        );
    }
    return null;
}

const COVERAGE_RUN_OPTIONS = {
    '--branch': false,
    '-a': false,
    '--append': false,
    '-p': false,
    '--parallel-mode': false,
    '--source': null,
    '--include': null,
    '--omit': null,
};
const COVERAGE_REPORT_OPTIONS = {
    '--fail-under': /^\d+(\.\d+)?$/,
    '--show-missing': false,
    '-m': false,
    '--skip-covered': false,
    '--no-skip-covered': false,
    '--skip-empty': false,
    '--precision': /^\d$/,
    '--include': null,
    '--omit': null,
};
const COVERAGE_SUBCOMMANDS = ['run', 'report', 'erase', 'xml', 'html', 'json', 'lcov'];

function checkCoverage(args, env, state, words) {
    const sub = args[0];
    if (sub === undefined || !COVERAGE_SUBCOMMANDS.includes(sub)) {
        return block(
            `Blocked: \`coverage ${sub ?? ''}\`; only ${COVERAGE_SUBCOMMANDS.join('/')} are allowed, with no --rcfile ` +
                '(a coverage config can load plugin code) and no other global option.'
        );
    }
    const key = riskyVariable(env);
    if (key !== undefined) return block(`Blocked: \`coverage\` with ${key} set; COVERAGE_RCFILE and PYTHON*/PYTEST_* variables load code.`);
    const rest = args.slice(1);
    if (sub !== 'run') {
        const { bad, operands } = parseOptions(rest, COVERAGE_REPORT_OPTIONS);
        if (bad !== undefined || operands.length) {
            return block(`Blocked: \`coverage ${sub} ${bad ?? operands[0]}\`; only --fail-under, --show-missing, --skip-covered, --skip-empty, --precision, --include and --omit are allowed.`);
        }
        return null;
    }
    // coverage run [options] (-m MODULE | SCRIPT) [args]: judge the program as python would run it.
    for (let i = 0; i < rest.length; i++) {
        const a = rest[i];
        if (a === '-m' || !a.startsWith('-')) return checkPython('python3', rest.slice(i), env, words, state);
        const name = a.split('=')[0];
        const rule = Object.hasOwn(COVERAGE_RUN_OPTIONS, name) ? COVERAGE_RUN_OPTIONS[name] : undefined;
        if (rule === undefined || (rule === false && a.includes('='))) {
            return block(`Blocked: \`coverage run ${a}\`; only --branch, --append, -p, --source, --include and --omit are allowed before the program.`);
        }
        if (rule === null && !a.includes('=')) i++;
    }
    return null;
}

/** `python3 -m MODULE`: modules that only read or compile. */
const PYTHON_READONLY_MODULES = new Set(['py_compile', 'compileall', 'unittest', 'json.tool', 'ast', 'tokenize', 'dis']);

/**
 * Source text a python/shell run from stdin would execute is judged by what
 * feeds it: a protected file read with `<` or piped, or a heredoc, a
 * here-string or what echo/printf prints that names one.
 */
function stdinFeedsProtected(words) {
    const { stdinFrom, hereString } = words;
    if (stdinFrom !== undefined && isProtected(stdinFrom)) return true;
    if (hereString !== undefined && extractSubstitutions(hereString).some(readsProtected)) return true;
    const feeders = pipeFeeders(words);
    return feeders.some(segmentReadsProtected) || fedTexts(words, feeders).some((t) => PROTECTED_TEXT.test(t));
}

function checkPython(cmd, args, env, words, state) {
    const key = riskyVariable(env);
    if (key !== undefined) {
        return block(`Blocked: \`${cmd}\` with ${key} set; PYTHON* variables (PYTHONPATH, PYTHONSTARTUP, ...) and PYTEST_*/COVERAGE_* can load code.`);
    }
    let module = null;
    let code = null;
    let i = 0;
    let rest = [];
    for (; i < args.length; i++) {
        const a = args[i];
        if (a === '--version' || a === '-V' || a === '--help' || a === '-h') return null;
        if (!a.startsWith('-') || a === '-') break;
        if (a === '--') {
            i++;
            break;
        }
        const cluster = /^-([BEIOPRSbdqsuvx]*)([mc])([\s\S]*)$/.exec(a);
        if (cluster) {
            const value = cluster[3] === '' ? (args[i + 1] ?? '') : cluster[3];
            rest = args.slice(cluster[3] === '' ? i + 2 : i + 1);
            if (cluster[2] === 'm') module = value;
            else code = value;
            break;
        }
        if (/^-[BEIOPRSbdqsuvx]+$/.test(a)) continue;
        if (a === '-W' || a === '-X') {
            i++;
            continue;
        }
        if (/^-[WX]./.test(a)) continue;
        return block(`Blocked: \`${cmd} ${a}\`; only the plain interpreter flags -B -E -I -O -s -S -u -v -x, -W/-X, -m and -c are allowed.`);
    }
    if (code !== null) {
        return PROTECTED_TEXT.test(code)
            ? block(`Blocked: \`${cmd} -c\` code names a protected script or the Tailscale API; it would run host-modifying code.`)
            : null;
    }
    if (module !== null) {
        if (module === 'pytest' || module === '_pytest') return checkPytest(rest, env, state);
        if (module === 'coverage') return checkCoverage(rest, env, state, words);
        if (PYTHON_READONLY_MODULES.has(module)) return null;
        if (PROTECTED_TEXT.test(module) || rest.some(isProtected)) {
            return block(`Blocked: \`${cmd} -m ${module}\` runs a protected script or names one.`);
        }
        return null;
    }
    const operand = args[i];
    if (operand === undefined || operand === '-') {
        // The program comes from stdin.
        return stdinFeedsProtected(words)
            ? block(`Blocked: \`${cmd}\` reads a protected script or the Tailscale API on stdin; it would run host-modifying code.`)
            : null;
    }
    if (isChecker(operand)) return checkUpstreamCheck(args.slice(i + 1), env, `Running ${operand}`);
    if (isProtected(operand)) return blockProtected(`\`${cmd} ${operand}\``);
    return null;
}

// ---------------------------------------------------------------------------
// Host-modifying commands
// ---------------------------------------------------------------------------

const PRIVILEGE = new Set(['sudo', 'doas', 'pkexec', 'run0', 'su', 'runuser']);
const CONTAINER_ENTER = new Set(['distrobox', 'distrobox-enter', 'distrobox-host-exec', 'toolbox']);
const CONTAINER_ENGINES = new Set(['podman', 'docker', 'nerdctl']);
const NET_CLIENTS = new Set(['curl', 'wget', 'http', 'https', 'xh', 'xhs', 'aria2c']);
// Under xargs the command line gains words read at run time, which no check here
// sees. Only commands that are read-only whatever their arguments are may run under
// xargs; everything else (gh, git, node, python, the checker, curl, ...) is refused.
// shellcheck is not one: it prints lines of the files it reads, and the
// location and secret-file rules can only vet the operands they see.
const XARGS_SAFE = new Set([
    'grep', 'egrep', 'fgrep', 'cat', 'wc', 'ls', 'head', 'tail', 'sort', 'uniq', 'echo', 'printf', 'true',
    'basename', 'dirname', 'stat', 'file',
]);
const XARGS_OPAQUE = (cmd) => !XARGS_SAFE.has(cmd);

// Scripts that change the live host or call the live Tailscale API.
const INSTALLERS = new Set(['install-dns-failover.sh', 'install-dns-failover', 'install.sh', 'in-container.sh']);
const CHECKERS = new Set(['dns-upstream-check.py', 'dns-upstream-check']);
// The installed copy of monitor.py is /usr/local/sbin/tailscale-dns-failover (tailscale-dns-failover/install.sh).
const PY_ONLY = new Set(['configure.py', 'monitor.py', 'tailscale-dns-failover']);
const isChecker = (word) => CHECKERS.has(basename(String(word)));
const PROTECTED_NAMES = [...INSTALLERS, ...CHECKERS, ...PY_ONLY];
/**
 * True for a protected script in any path form (`./monitor.py`,
 * `tailscale-dns-failover/install.sh`, ...), or for a word whose file name the
 * shell could expand into one: a pathname pattern that matches a protected
 * name (`monit?r.py`, `monitor.p*`, `inst[a]ll.sh`) or a brace expansion,
 * which can build any name (`mon{itor,x}.py`). The tokenizer has already
 * dropped quotes, so a quoted `*` counts too.
 */
export function isProtected(word) {
    const w = String(word);
    const name = basename(w);
    if (INSTALLERS.has(name) || CHECKERS.has(name) || PY_ONLY.has(name)) return true;
    const last = w.slice(w.lastIndexOf('/') + 1);
    if (/[{}]/.test(last)) return true;
    if (!/[*?[]/.test(last)) return false;
    return PROTECTED_NAMES.some((n) => globMatch(last, n));
}

/**
 * A pathname pattern as a regular expression that matches at least every
 * name the shell would match: `*` and `?` as in the shell, and a bracket
 * expression (with `[:class:]` parts and a leading `]` handled) as any one
 * character. An unclosed `[` is a literal, as in the shell.
 *
 * The shared globMatches() reads POSIX classes (`[[:alpha:]]`) since akmods
 * 9d62f85, but matches a set by its members; this reading stays because it is
 * broader: a set that bash could match by another rule (`[G]it` under
 * `shopt -s nocaseglob`, a range in a locale's collation order) still counts.
 */
function globMatch(pattern, text) {
    // Match a pathname pattern against one name in linear time, so an input
    // cannot blow the hook's time budget (a pattern of many `*` compiled to a
    // regexp — `.*.*.*…` — backtracks exponentially against a non-matching
    // name, and that regexp runs inside a single `.test()` call that the
    // per-step budget check in spend() can never interrupt, so the hook runs
    // past its timeout and Claude Code then runs the command unchecked). This
    // is the classic single-star-pointer algorithm: `*` matches any run, `?`
    // and a bracket expression match one character, every other character is
    // literal, and an unclosed `[` is literal — the same semantics the old
    // regexp gave.
    let p = 0;
    let t = 0;
    let star = -1;
    let afterStar = 0;
    const consumesOne = (i) =>
        pattern[i] === '?' || (pattern[i] === '[' && bracketEnd(pattern, i) !== -1);
    while (t < text.length) {
        if (p < pattern.length && consumesOne(p)) {
            p = pattern[p] === '[' ? bracketEnd(pattern, p) + 1 : p + 1;
            t++;
        } else if (p < pattern.length && pattern[p] === '*') {
            star = p;
            afterStar = t;
            p++;
        } else if (p < pattern.length && pattern[p] === text[t]) {
            p++;
            t++;
        } else if (star !== -1) {
            p = star + 1;
            afterStar++;
            t = afterStar;
        } else {
            return false;
        }
    }
    while (pattern[p] === '*') p++;
    return p === pattern.length;
}

/** Index of the `]` closing the bracket expression opened at `start`, or -1. */
function bracketEnd(pattern, start) {
    let j = start + 1;
    if (pattern[j] === '!' || pattern[j] === '^') j++;
    if (pattern[j] === ']') j++;
    while (j < pattern.length) {
        if (pattern[j] === '[' && ':=.'.includes(pattern[j + 1] ?? 'x')) {
            // An unclosed `[:` / `[=` / `[.` is no class: the shell takes the
            // `[` as one more member of the set (`[[:a]` matches `[`, `:` or `a`).
            const close = pattern.indexOf(`${pattern[j + 1]}]`, j + 2);
            j = close === -1 ? j + 1 : close + 2;
        } else if (pattern[j] === ']') {
            return j;
        } else {
            j++;
        }
    }
    return -1;
}
// Code text (python -c, a script piped to python) that names a protected script or the Tailscale API.
const PROTECTED_TEXT = /install[-_]dns[-_]failover|dns[-_]upstream[-_]check|\bmonitor\b|\bconfigure\b|in-container|tailscale\.com/i;
const TAILSCALE_API = /tailscale\.com/i;

/** True if a tokenized segment names a protected script as an argument or reads it with `<`. */
function segmentReadsProtected(seg) {
    return seg.some(isProtected) || (seg.stdinFrom !== undefined && isProtected(seg.stdinFrom));
}

/** True if a command line (a substitution body) reads or names a protected script. */
function readsProtected(commandLine) {
    return tokenize(commandLine).some(segmentReadsProtected);
}

function blockProtected(what) {
    return block(
        `Blocked: ${what} would execute an installer, configure.py or monitor.py (or dns-upstream-check.py against the host). ` +
            'These change /etc and systemd, write root-only credentials or call the live Tailscale API (monitor.py --dry-run included). ' +
            'Exercise the code with `python3 -m pytest` (fakes, temp dirs) or the tests/e2e container harness. ' +
            '`distrobox enter` / `toolbox run` reach the real container and never qualify.'
    );
}

/**
 * Real path of an absolute, non-expanding path, or null. Relative paths, `..`,
 * `$ ~ ` * ? [ { \` never qualify: the shell resolves them against its own
 * state, not the hook's.
 */
function realAbsolute(value) {
    if (!value || !isAbsolute(value) || /[$`~*?[{\\]/.test(value) || value.split('/').includes('..')) return null;
    try {
        return realpathSync(value);
    } catch {
        return null;
    }
}

/** The directories a dns-upstream-check run may use: the OS temp dir, /tmp, /var/tmp and the project's tests/. */
function scratchRoots() {
    const roots = new Set();
    for (const dir of [tmpdir(), '/tmp', '/var/tmp']) {
        try {
            roots.add(realpathSync(dir));
        } catch {
            // missing on this platform
        }
    }
    roots.add(join(projectRoot(), 'tests'));
    return [...roots];
}

const inScratch = (real) => scratchRoots().some((root) => strictlyInside(real, root));

function scratchDirOk(value) {
    const real = realAbsolute(value);
    if (real === null || !inScratch(real)) return false;
    try {
        return statSync(real).isDirectory();
    } catch {
        return false;
    }
}

/** The pid file may not exist yet; its parent must be a scratch dir, and an existing file must really be one inside it. */
function scratchPidFileOk(value) {
    if (!value || value.endsWith('/') || !isAbsolute(value) || /[$`~*?[{\\]/.test(value) || value.split('/').includes('..')) return false;
    if (!scratchDirOk(dirname(value))) return false;
    let real;
    try {
        real = realpathSync(value);
    } catch (err) {
        // Absent: fine. A dangling symlink also lands here, so look at the link itself.
        if (err.code !== 'ENOENT') return false;
        try {
            lstatSync(value);
            return false; // a link with no target
        } catch {
            return true; // absent: the checker creates it inside the verified directory
        }
    }
    try {
        return statSync(real).isFile() && inScratch(real);
    } catch {
        return false;
    }
}

const UPSTREAM_VALUE_OPTIONS = new Set(['--directory', '--pid-file', '--primary-port', '--backup-port']);

/**
 * dns-upstream-check.py rewrites /run/dns-upstream and SIGHUPs the real
 * dnsmasq. It is runnable only as `--no-reload --directory D --pid-file P`
 * with D and P inside scratch space (checked on disk), and no other option.
 */
function checkUpstreamCheck(args, env, what) {
    const key = riskyVariable(env);
    if (key !== undefined) return block(`Blocked: ${what} with ${key} set; PYTHON* variables can load code into the checker.`);
    let noReload = false;
    let helpOnly = false;
    const directories = [];
    const pidFiles = [];
    for (let i = 0; i < args.length; i++) {
        const a = args[i];
        const m = /^(--[a-z-]+)=([\s\S]*)$/.exec(a);
        const name = m ? m[1] : a;
        if (name === '--no-reload' && !m) noReload = true;
        else if ((name === '-h' || name === '--help') && !m) helpOnly = true;
        else if (UPSTREAM_VALUE_OPTIONS.has(name)) {
            const value = m ? m[2] : args[++i];
            if (value === undefined) return blockUpstream(what, `${name} has no value`);
            if (name === '--directory') directories.push(value);
            else if (name === '--pid-file') pidFiles.push(value);
            else if (!/^\d+$/.test(value)) return blockUpstream(what, `${name} must be a number`);
        } else {
            return blockUpstream(what, `\`${a}\` is not one of the options spelled in full: --no-reload --directory --pid-file --primary-port --backup-port`);
        }
    }
    if (helpOnly && !noReload && !directories.length && !pidFiles.length) return null;
    if (!noReload) return blockUpstream(what, 'it is missing --no-reload (it would SIGHUP the real dnsmasq)');
    if (!directories.length || !pidFiles.length) return blockUpstream(what, 'it needs both --directory and --pid-file');
    const badDir = directories.find((d) => !scratchDirOk(d));
    if (badDir !== undefined) return blockUpstream(what, `--directory ${badDir} is not an existing directory inside the temp dir, /tmp, /var/tmp or tests/`);
    const badPid = pidFiles.find((p) => !scratchPidFileOk(p));
    if (badPid !== undefined) return blockUpstream(what, `--pid-file ${badPid} is not a file inside the temp dir, /tmp, /var/tmp or tests/`);
    return null;
}

function blockUpstream(what, why) {
    return block(
        `Blocked: ${what}: ${why}. dns-upstream-check.py may run only with --no-reload and absolute --directory/--pid-file ` +
            'paths (no .., ~, $) that exist inside the OS temp dir, /tmp, /var/tmp or this project\'s tests/; the real one writes /run/dns-upstream and SIGHUPs dnsmasq.'
    );
}

/** `distrobox enter`, `toolbox run|enter`: the real container, always refused; `distrobox-host-exec cmd`: cmd is analysed as running for real. */
function checkContainerEnter(cmd, args, state, words) {
    const sub = args.find((a) => !a.startsWith('-'));
    if (cmd === 'distrobox-enter' || (cmd === 'distrobox' && sub === 'enter') || (cmd === 'toolbox' && (sub === 'run' || sub === 'enter'))) {
        return block(`Blocked: \`${cmd}${sub ? ` ${sub}` : ''}\` enters the developer's real long-lived container; use \`podman run\` of tests/e2e instead.`);
    }
    if (cmd !== 'distrobox-host-exec') return null; // other distrobox/toolbox subcommands (create, list, ephemeral, ...) run nothing of ours
    const at = args.findIndex((a) => !a.startsWith('-'));
    const inner = at === -1 ? [] : args.slice(at);
    if (!inner.length) {
        return block('Blocked: `distrobox-host-exec` with no command starts a shell on the host, which runs whatever reaches its stdin; name the command to run.');
    }
    return checkSegment(carryInput(words, inner), Object.assign(Object.create(state), { cwd: null }));
}

// systemd subcommands that only read. Anything else (start, stop, restart,
// reload, enable, disable, mask, kill, daemon-reload, edit, link, ...) changes state.
const SYSTEMCTL_READONLY = new Set([
    'status', 'is-active', 'is-enabled', 'is-failed', 'show', 'cat', 'list-units', 'list-unit-files', 'list-timers',
    'list-sockets', 'list-dependencies', 'list-jobs', 'list-machines', 'get-default', 'is-system-running',
    'show-environment', 'help',
]);
// Names of the units and daemons this project manages.
const MANAGED_UNIT = /dnsmasq|stubby|dns-upstream|dns-failover/i;

function checkSystemctl(args) {
    const { sub } = firstWord(args, [
        '-H', '--host', '-M', '--machine', '-p', '--property', '-t', '--type', '-s', '--signal', '-n', '--lines', '-o', '--output',
        '--state', '--root', '--kill-whom', '--kill-who', '--job-mode', '--reason', '--message', '-T',
    ]);
    if (sub === undefined || SYSTEMCTL_READONLY.has(sub)) return null;
    const otherScope = args.some((a) => /^(--system|--global|--root|--host|--machine)(=|$)/.test(a) || /^-[HM]/.test(a));
    if (args.includes('--user') && !otherScope && !args.some((a) => MANAGED_UNIT.test(a))) return null;
    return block(
        `Blocked: \`systemctl ${sub}\` changes system state or touches dnsmasq/stubby/this project's units on the host. ` +
            'Only read-only subcommands (status, is-active, show, list-*, ...) and --user changes to unrelated user units are allowed.'
    );
}

function checkService(args) {
    // Only the standalone `service --status-all` is read-only. `service NAME ACTION`
    // (even `status`) and any extra word beside --status-all (`service dnsmasq
    // restart --status-all`) are refused.
    if (args.length === 1 && args[0] === '--status-all') return null;
    return block('Blocked: `service` is only allowed as exactly `service --status-all`; any other form can start, stop or reload system services (dnsmasq, stubby) on the host.');
}

// Options a throwaway `run`/`create` may carry before the image. Anything else is
// refused (--privileged, --volumes-from, --pid/--network/--ipc/--uts/--userns=host,
// --cap-add, --device, --security-opt, ...): --network=host would collide with the
// host's real Stubby listeners on 127.0.0.1:5453/5454 and --pid=host would let
// dns-upstream-check.py signal the host's dnsmasq. Value: false = flag, null = a value.
const CONTAINER_RUN_OPTIONS = {
    '--rm': false, '-i': false, '-t': false, '-it': false, '-ti': false, '--interactive': false, '--tty': false,
    '-w': null, '--workdir': null, '-e': null, '--env': null, '--name': null,
    '-v': null, '--volume': null, '--mount': null,
};

function checkContainerRun(cmd, sub, args, state) {
    const at = args.indexOf(sub);
    const opts = [];
    for (let i = at + 1; i < args.length; i++) {
        const a = args[i];
        if (!a.startsWith('-') || a === '-') break; // the image: everything after it is the container's command
        const eq = a.indexOf('=');
        const name = a.startsWith('--') && eq !== -1 ? a.slice(0, eq) : a;
        const attached = /^-[vwe]./.test(a) ? a.slice(0, 2) : null;
        const key = attached ?? name;
        if (!Object.hasOwn(CONTAINER_RUN_OPTIONS, key)) {
            const why = /^--privileged/.test(a) ? 'gives the container the host; the e2e harness needs no privileges' :
                `is not on the allowlist (${Object.keys(CONTAINER_RUN_OPTIONS).join(' ')}); it could share the host's namespaces, volumes or devices`;
            return block(`Blocked: \`${cmd} ${sub} ${a}\` ${why}.`);
        }
        if (CONTAINER_RUN_OPTIONS[key] === null) {
            if (attached) opts.push(a);
            else if (a.startsWith('--') && eq !== -1) opts.push(a);
            else {
                if (args[i + 1] === undefined) return block(`Blocked: \`${cmd} ${sub} ${a}\` has no value.`);
                opts.push(a, args[++i]);
            }
        } else opts.push(a);
    }
    const mount = hostMountRefusal(opts, state);
    if (mount !== undefined) {
        return block(`Blocked: \`${cmd} ${sub}\` mounts ${mount || '(unparseable)'} from the host; only the project (or temp dirs) may be mounted.`);
    }
    return null;
}

/** dnsmasq and stubby run only to validate a configuration and exit. */
function checkDaemon(cmd, args) {
    const valueOpt = cmd === 'dnsmasq' ? ['-C', '--conf-file'] : ['-C'];
    const check = cmd === 'dnsmasq' ? ['--test', '--version', '--help', '-v', '-h'] : ['-i', '-V', '-h'];
    let checking = false;
    for (let i = 0; i < args.length; i++) {
        const a = args[i];
        if (check.includes(a)) checking = true;
        else if (valueOpt.includes(a)) {
            if (args[++i] === undefined) return blockDaemon(cmd);
        } else if (!(cmd === 'dnsmasq' && /^--conf-file=./.test(a)) && !(/^-C./.test(a))) return blockDaemon(cmd);
    }
    return checking ? null : blockDaemon(cmd);
}

function blockDaemon(cmd) {
    const ok = cmd === 'dnsmasq' ? '`dnsmasq --test [--conf-file FILE]`' : '`stubby -i [-C FILE]`';
    return block(`Blocked: running \`${cmd}\` would start (or signal) the host's DNS daemon; only ${ok} (validate and exit), --version and --help are allowed.`);
}

const TAILSCALE_READONLY = ['status', 'version', 'ip', 'ping', 'netcheck', 'whois', 'help'];

function checkTailscale(args) {
    const { sub } = firstWord(args, ['--socket']);
    if (sub === undefined || TAILSCALE_READONLY.includes(sub)) return null;
    return block(
        `Blocked: \`tailscale ${sub}\` can change the tailnet or this node's DNS settings (the change monitor.py makes); only ${TAILSCALE_READONLY.join('/')} are allowed.`
    );
}

function checkNetClient(cmd, args) {
    const named = args.find((a) => TAILSCALE_API.test(a));
    if (named !== undefined) return block(`Blocked: \`${cmd} ${named}\` is a Tailscale API call; agents never call it (it needs real credentials and can change the tailnet's DNS).`);
    // A URL list in a file is invisible here.
    const hidden = args.find((a) =>
        cmd === 'curl' ? /^-[a-zA-Z]*K/.test(a) || a === '--config' || a.startsWith('--config=')
            : cmd === 'wget' ? /^-[a-zA-Z]*[ie]/.test(a) || /^--(input-file|config|execute)(=|$)/.test(a)
                : false
    );
    if (hidden !== undefined) return block(`Blocked: \`${cmd} ${hidden}\` reads URLs or settings from a file this hook cannot inspect (it could hold api.tailscale.com).`);
    return null;
}

/**
 * Host paths a throwaway container must not be given. Only the project, scratch
 * space and named volumes are fine. A source the shell would expand (`~`, `$VAR`
 * other than a bare `$PWD`, globs) or resolve against the working directory
 * (`$PWD`, `.`, a relative path) is judged by where that directory really is:
 * `cd /etc && podman run -v "$PWD":/etc ...` mounts the host's /etc.
 */
function hostMountRefusal(args, state) {
    const sources = [];
    for (let i = 0; i < args.length; i++) {
        const a = args[i];
        let value = null;
        if (a === '-v' || a === '--volume' || a === '--mount') value = args[++i] ?? '';
        else if (a.startsWith('--volume=') || a.startsWith('--mount=')) value = a.slice(a.indexOf('=') + 1);
        else if (/^-v./.test(a)) value = a.slice(2);
        if (value === null) continue;
        if (/(^|,)type=/.test(value) || /(^|,)(source|src)=/.test(value)) {
            sources.push(...[...value.matchAll(/(?:^|,)(?:source|src)=([^,]*)/g)].map((m) => m[1]));
        } else sources.push(value.split(':')[0]);
    }
    const root = projectRoot();
    return sources.find((src) => {
        if (/^[A-Za-z0-9][A-Za-z0-9_.-]*$/.test(src) && !src.startsWith('.')) return false; // a named volume
        if (src.startsWith('/')) {
            const real = realAbsolute(src);
            return real === null || !(insideOrEqual(real, root) || inScratch(real));
        }
        // Relative to the shell's directory: `$PWD`, `${PWD}`, `.`, `./x`, `x/y`.
        const rel = src.replace(/^\$\{?PWD\}?(?=\/|$)/, '.');
        if (/[$`~*?[{\\]/.test(rel) || rel.split('/').includes('..') || !cwdInProject(state)) return true;
        const abs = resolve(cwdOf(state), rel);
        let real = abs;
        try {
            real = realpathSync(abs);
        } catch {
            // not on disk: judged by its text
        }
        return !(insideOrEqual(abs, root) && insideOrEqual(real, root));
    });
}

// ---------------------------------------------------------------------------
// Segment / command analysis
// ---------------------------------------------------------------------------

/**
 * `find ... -exec|-execdir|-ok|-okdir CMD ARGS ;` (or `{} +`) runs CMD for each
 * file: analyse each such command like a segment of its own. -execdir and
 * -okdir run it from the directory of each file, so its directory is unknown.
 */
function checkFindExec(args, state) {
    for (let i = 0; i < args.length; i++) {
        if (!FIND_EXEC.includes(args[i])) continue;
        let end = i + 1;
        while (end < args.length && args[end] !== ';' && !(args[end] === '+' && args[end - 1] === '{}')) end++;
        const st = Object.assign(Object.create(state), args[i].endsWith('dir') ? { cwd: null } : {});
        const r = checkSegment(args.slice(i + 1, end), st);
        if (r) return r;
        i = end;
    }
    return null;
}

// bash looks a relative `cd DIR` or `pushd DIR` up in each folder of $CDPATH
// before the current one (#232): `CDPATH=$HOME; cd .config` lands in
// ~/.config. A command line that mentions the name in any way (an assignment,
// an array, export, declare, readonly, read, printf -v, a nameref) may set it,
// so any mention counts.
const MENTIONS_CDPATH = /CDPATH/;

// Whether a command line may name CDPATH. Three readings, as the shell has
// several ways to spell the name: the raw text once backslash-newline pairs,
// quotes, backslashes and `$` are removed (`CDP''ATH`, `CDP\<newline>ATH`); the
// tokenised words, which hold ANSI-C escapes decoded (`$'\x43DPATH'`); and each
// brace form of those words (`C{D,}PATH`). A word with too many brace forms to
// list fails closed, as naming CDPATH.
function mentionsCdpath(command, segments) {
    if (MENTIONS_CDPATH.test(command.replace(/\\\n/g, '').replace(/[$"'\\]/g, ''))) return true;
    return segments.some((words) =>
        words.some((w) => (braceForms(w) ?? ['CDPATH']).some((f) => MENTIONS_CDPATH.test(f)))
    );
}

// The targets bash never looks up in $CDPATH: an absolute path, `.`, `..`,
// and paths starting with `./` or `../`.
const CDPATH_EXEMPT_TARGET = /^(?:\/|\.\.?(?:\/|$))/;

// `ln` makes or replaces a link before a later `cd` on the same line follows
// it (`ln -s /tmp t && cd t`, `ln -sfn /tmp link; cd link`), so the folder the
// hook sees on disk is not the one the shell enters. `mv` and `cp` do the same
// (`mv out tests && cd tests`, `rm -rf tests && cp -P out tests`). The raw text is read the
// way mentionsCdpath() reads it (quotes, backslashes and `$` removed), and the
// tokenised words by their base name and each brace form (`/bin/ln`,
// `$'\x6cn'`, `l{n,}`). A word with too many brace forms to list fails closed,
// as naming one.
const MENTIONS_LINKER = /(?:^|[^\w.+-])(?:ln|mv|cp)(?:$|[^\w.+-])/;
const LINKERS = new Set(['ln', 'mv', 'cp']);

function mentionsLink(command, segments) {
    if (MENTIONS_LINKER.test(command.replace(/\\\n/g, '').replace(/[$"'\\]/g, ''))) return true;
    return segments.some((words) => words.some((w) => (braceForms(w) ?? ['ln']).some((f) => LINKERS.has(basename(f)))));
}

/** Whether a path exists now, links followed. A dangling link does not. */
function existsNow(path) {
    try {
        statSync(path);
        return true;
    } catch {
        return false;
    }
}

/** Where `cd DIR` leaves the shell: DIR if it is plainly inside the project, else null (unknown). */
function cdTarget(args, state) {
    const target = args.find((a) => !a.startsWith('-'));
    const base = cwdOf(state);
    if (target === undefined || target === '-' || base === null || EXPANDING_PATH.test(target)) return null;
    // With CDPATH set on this line the folder depends on its value.
    if (state.cdpath && !CDPATH_EXEMPT_TARGET.test(target)) return null;
    // With ln, mv or cp on this line the target may have become a link out of the checkout.
    if (state.linking) return null;
    const dir = resolve(base, target);
    // A folder that does not exist yet is made by this line, by ln or any
    // other program, and may be a link out of the checkout (#244).
    if (!existsNow(dir)) return null;
    return pathInProject(dir) ? dir : null;
}

const DAEMON_NAMES = new Set(['dnsmasq', 'stubby', 'tailscaled']);

// Every name checkSegment() checks or looks through, with the python and
// pytest spellings a wildcard is matched against (isPython() and isPytest()
// also take every version spelled out, such as python3.11).
const CHECKED_NAMES = new Set([
    ...PRIVILEGE, 'gh', 'git', 'node', 'nodejs', 'eval', 'source', 'coverage', 'systemctl', 'service', 'dnsmasq', 'stubby',
    'tailscale', 'tailscaled', 'pkill', 'killall', 'systemd-run', 'flatpak-spawn', 'bwrap', 'watch', 'flock', 'find',
    ...SHELLS, ...CONTAINER_ENTER, ...CONTAINER_ENGINES, ...NET_CLIENTS,
    'python', 'python3', 'pypy3', 'pytest', 'py.test',
]);
// How the shell may build one of those names out of a word (brace groups,
// wildcards); see commandNameReader() in shell-reader.mjs.
const { builtCommandName } = commandNameReader(CHECKED_NAMES);

/** Whether this word names a command checkSegment() checks or looks through. */
function namesCheckedOrDaemon(a) {
    const name = basename(a);
    return CHECKED_NAMES.has(name) || isPython(name) || isPytest(name);
}

// Behind a program this hook does not list, a wildcard that fits more of the
// names than this is a list of files (`ls tests/*`, `wc -l docs/s*`); as a
// command it would run whichever file sorts first, not the checked one.
const MAX_GLOB_NAMES = 4;

/**
 * The checked names the shell could run from this word although the word
 * spells none of them out (#124), as { braces, names }. `names` holds each
 * checked name a brace form of the word is (`{git,}`, `g{i,x}t`) or a
 * wildcard in it can match (`/usr/bin/g?t`, and a bare `g?t`, which runs git
 * once a file named git sits in the working directory). `braces` is true when
 * brace expansion is how the word gets there, and also when the word has more
 * brace forms than the shared reader expands (MAX_BRACE_FORMS), so it may
 * build any of them. Both are empty for a plain word.
 *
 * The reading is the shared builtCommandName(), with this guard's stricter
 * readings kept on top of it: a brace form also counts when it is a python or
 * pytest version the list does not spell out (`{python3.11,}`,
 * `python3.1{1..1}`); the word with
 * its braces and commas taken out counts as one more form; and a wildcard is
 * matched with globMatch(), which reads a bracket expression as any one
 * character (so `[[:alpha:]]it` and `[!x]it` count as git), and reads a word
 * made only of `*` and `?` as every name it fits.
 */
export function builtNames(word, commandWord = false) {
    if (!/[{}*?[]/.test(word)) return { braces: false, names: [] };
    const shared = builtCommandName(word, commandWord);
    const found = new Set(shared?.globs);
    // Every brace form the shared reader makes: comma groups, sequences
    // (`python3.1{1..1}` is python3.11) and groups bash leaves as written.
    const forms = braceForms(word) ?? [word];
    if (/[{}]/.test(word)) forms.push(word.replace(/[{},]/g, ''));
    for (const form of forms) {
        if (!form || /\s/.test(form)) continue; // a word with a space in it names no program
        if (form !== word && namesCheckedOrDaemon(form)) found.add(basename(form));
        const last = form.slice(form.lastIndexOf('/') + 1);
        if (!/[*?[]/.test(last)) continue;
        for (const name of CHECKED_NAMES) if (globMatch(last, name)) found.add(name);
    }
    const names = [...found];
    return { braces: Boolean(shared?.braces) || (names.length > 0 && /[{}]/.test(word)), names };
}

/**
 * Whether a command string names a command this hook checks: a word of it
 * split on COMMAND_STRING_SEPARATORS, as written or unquoted, or a word as the
 * shell reads it (`$'\x67it'` decoded, `{git,}` kept whole). `named(word)` says
 * whether a word names one; `builds(word)` whether the first word of a command,
 * read as one the shell runs (`* push`), builds one. A `$'...'` string the
 * reader may misread counts too. Shared by checkUnlistedProgram() and the
 * systemd-run / flatpak-spawn / bwrap check, so both read a string alike.
 */
function stringNamesCommand(text, named, builds) {
    const names = (t) => t.split(COMMAND_STRING_SEPARATORS).some(named);
    if (names(text) || names(unquoted(text)) || MISREAD_ANSI_C.test(text)) return true;
    return tokenize(text).some((seg) => seg.some(named) || (seg.length > 0 && builds(seg[0])));
}

/**
 * For a segment whose command is a program this hook neither checks nor steps
 * over (`setarch x86_64 git diff ...`, `prlimit ...`, `script -qc '...'`), the
 * refusal for the checked command it would run, or null. Each later word that
 * names a checked command is checked from there to the end, with the
 * assignments in front of the program, and each command string a later word
 * carries is checked as a command line of its own. A command that passes alone
 * still passes behind any program. Only over-refusing is guessed at: an option
 * value that reads as a checked command (`uname -- git diff --no-index a b`)
 * is refused too. A protected script named behind such a program is not read:
 * the hook cannot tell `cat install.sh` from a program that runs it.
 * `input` is the segment whose stdin the command behind the program reads.
 */
function checkUnlistedProgram(w, inlineEnv, state, input) {
    const cmd = w[0];
    if (ARGUMENT_ONLY_PROGRAMS.has(cmd)) return null;
    // Behind a look-up tool (`pgrep -a dnsmasq`, `journalctl -u stubby`) a
    // daemon's name is what it looks up, so it is not read as a command there.
    // Behind any other program it is, in a later word and in a command string.
    const lookup = DAEMON_LOOKUP_PROGRAMS.has(cmd);
    const skipped = (name) => lookup && DAEMON_NAMES.has(name);
    const namesCheckedCommand = (a) => !skipped(basename(a)) && namesCheckedOrDaemon(a);
    // The checked names braces or a wildcard in a path build (#124). Braces
    // are read as written: checkSegment() refuses them. A wildcard is read as
    // each name it fits, unless it fits so many that it is a list of files.
    // `commandWord` reads the word as one the shell runs (see builtNames()).
    const builtCommand = (a, commandWord = false) => {
        const { braces, names } = builtNames(a, commandWord);
        const kept = names.filter((name) => !skipped(name));
        // Too many brace forms to read (no names): it may build any checked name.
        if (braces && (kept.length || !names.length)) return [a];
        return kept.length <= MAX_GLOB_NAMES ? kept : [];
    };
    const env = Object.entries(inlineEnv).map(([name, value]) => `${name}=${value}`);
    let checked = 0;
    for (let n = 1; n < w.length; n++) {
        spend();
        let refusal = null;
        const readings = namesCheckedCommand(w[n]) ? [w[n]] : builtCommand(w[n]);
        if (readings.length) {
            if (++checked > MAX_UNLISTED_INNER) {
                return block(
                    `Blocked: more than ${MAX_UNLISTED_INNER} commands this hook checks behind \`${basename(cmd)}\`, ` +
                        'too many to read. Run them as commands of their own.'
                );
            }
            let start = n;
            while (start > 1 && isAssignment(w[start - 1])) start--;
            for (const name of readings) {
                refusal = checkSegment(carryInput(input, [...env, ...w.slice(start, n), name, ...w.slice(n + 1)]), Object.create(state));
                if (refusal) break;
            }
        }
        if (!refusal) {
            const named = (piece) => Boolean(piece) && (namesCheckedCommand(piece) || builtCommand(piece).length > 0);
            const builds = (word) => builtCommand(word, true).length > 0;
            for (const text of commandStrings(w[n])) {
                spend();
                if (!stringNamesCommand(text, named, builds)) continue;
                refusal = checkCommand(text, Object.create(state));
                if (refusal) break;
            }
        }
        if (refusal) {
            return {
                ...refusal,
                reason:
                    `\`${basename(cmd)}\` runs a command that is refused on its own, and bypass and auto modes ` +
                    `prompt for neither, so it is checked as though it stood alone. ${refusal.reason}`,
            };
        }
    }
    return null;
}

// ---------------------------------------------------------------------------
// Text fed to a shell or Python on stdin (Danathar/atomic-image-builder#1128)
// ---------------------------------------------------------------------------

// The most text `echo` and `printf` may print into one shell. A printf format
// repeats for the remaining arguments, so a short command can print more than
// Node can hold.
const MAX_PRINTED = 65536;

// Programs whose arguments can name a shell (`rg bash`, `bat -l bash`) while
// their stdin is only searched or shown, so it is not read as that shell's.
const STDIN_IS_DATA = new Set(['rg', 'bat']);

/** Give the segment `to` the stdin of `from`: a program in front of a shell (`setarch x86_64 sh`) hands it on. */
function carryInput(from, to) {
    const { pipedFrom, subshellLine, stdinFrom, hereString, heredocBody } = from;
    return Object.assign(to, { pipedFrom, subshellLine, stdinFrom, hereString, heredocBody });
}

// A `)`, any redirections of the subshell, then a pipe (not `||`). The target is
// taken whole (lookahead and \1): if it could give digits back to the next \d*,
// `)>11>11...` with no pipe would backtrack exponentially, past any spend().
const PIPED_PAREN = /\)(?:\s*\d*(?:>&|&>|>>?|<)\s*(?=([^\s|;&()<>]+))\1)*\s*\|(?!\|)/;

/** Note on each segment what pipeFeeders() needs to know about its line. */
function markPipedGroups(command, segments) {
    const subshellPiped = PIPED_PAREN.test(command.replace(/\\\n/g, ''));
    segments.forEach((words, index) => {
        // A segment of redirections alone (`( ... ) 2>&1 | sh`) counts as a closer too.
        if (words.every((w) => Object.hasOwn(GROUP_CLOSERS, w))) Object.assign(words, { groupLine: segments, groupIndex: index });
        if (subshellPiped) words.subshellLine = segments;
    });
}

/**
 * The segments whose output the segment `words` may read through a pipe. When
 * one of them closes a group (`{ ...; }`, `if ...; fi`, `done`), every earlier
 * segment in the line is one too: where the group began is not tracked here.
 * The reader records no pipe after a `)`, so in a line that pipes a subshell
 * every segment is one. Both only refuse more.
 */
function pipeFeeders({ pipedFrom, subshellLine }) {
    const feeders = new Set(subshellLine);
    let groupEnd = 0;
    let line;
    for (let p = pipedFrom; p; p = p.pipedFrom) {
        spend();
        feeders.add(p);
        if (p.groupLine && p.groupIndex > groupEnd) ({ groupLine: line, groupIndex: groupEnd } = p);
    }
    for (let k = 0; k < groupEnd; k++) feeders.add(line[k]);
    return [...feeders];
}

function tooMuchPrinted() {
    return new OverBudget(
        `Blocked: this command prints more than ${MAX_PRINTED} characters into a shell or Python, too much to check. ` +
            'Put the text in a script file, or run its commands as commands of their own.'
    );
}

// A backslash escape: `\xHH`, `\uHHHH`, `\UHHHHHHHH`, octal, or one character.
// printf's format writes octal as `\NNN`, `echo -e` as `\0NNN`, and `%b` takes both.
const FORMAT_ESCAPE = String.raw`\\(x[\da-fA-F]{1,2}|u[\da-fA-F]{1,4}|U[\da-fA-F]{1,8}|[0-7]{1,3}|[\s\S])`;
const ECHO_ESCAPES = /\\(x[\da-fA-F]{1,2}|u[\da-fA-F]{1,4}|U[\da-fA-F]{1,8}|0[0-7]{0,3}|[\s\S])/g;
const PERCENT_B_ESCAPES = /\\(x[\da-fA-F]{1,2}|u[\da-fA-F]{1,4}|U[\da-fA-F]{1,8}|0[0-7]{0,3}|[1-7][0-7]{0,2}|[\s\S])/g;
// An escape or a conversion, read in one pass: a `%` that an escape prints starts no conversion.
const FORMAT_PARTS = new RegExp(`${FORMAT_ESCAPE}|%(?:%|([-+ #0-9.*]*)([a-zA-Z]))`, 'g');

/** What the escape `\` + `body` prints. A NUL prints nothing here, as the shell reading it drops it. */
function decodeEscape(body) {
    const numeric = /^(?:[xuU].|[0-7])/.test(body);
    if (!numeric) return ANSI_C_ESCAPES[body] ?? `\\${body}`;
    const hex = /^[xuU]/.test(body);
    const code = hex ? parseInt(body.slice(1), 16) : parseInt(body, 8) & 0xff;
    if (code > 0x10ffff) return `\\${body}`;
    return code ? String.fromCodePoint(code) : '';
}

/** `text` as `echo -e` or `%b` prints it. `stopped` is true after `\c`, which ends all output. */
function decodeEscapes(text, pattern) {
    let stopped = false;
    const decoded = text.replace(pattern, (all, body, at) => {
        if (stopped) return '';
        if (body !== 'c') return decodeEscape(body);
        stopped = true;
        return '';
    });
    return { text: decoded, stopped };
}

/**
 * What `printf FORMAT ARGS...` prints, closely enough to read the commands in
 * it: each conversion prints its argument as written, and the format repeats
 * while arguments remain, as the shell does it.
 */
function printfOutput(format, args) {
    let used = 0;
    let printed = '';
    let before;
    let stopped = false;
    do {
        spend();
        before = used;
        printed += format.replace(FORMAT_PARTS, (all, escape, flags, type) => {
            if (stopped) return '';
            if (escape !== undefined) return decodeEscape(escape);
            if (all === '%%') return '%';
            used += flags.split('*').length - 1; // each `*` takes an argument as a width
            const value = args[used++] ?? '';
            if (type !== 'b') return value;
            const decoded = decodeEscapes(value, PERCENT_B_ESCAPES);
            stopped = decoded.stopped;
            return decoded.text;
        });
        if (printed.length > MAX_PRINTED) throw tooMuchPrinted();
    } while (!stopped && used > before && used < args.length);
    return printed;
}

/**
 * What an `echo` or `printf` segment prints, as `{ text, end, operands }`, or
 * null for any other command. `end` is the newline `echo` prints after `text`,
 * empty with -n or after `\c`; printf's `text` already holds all it prints.
 * `echo` keeps every word after its own leading -n/-e/-E, since a later one is
 * an option of the printed command. `operands` is printf's arguments without
 * the format, read on their own as well, so a format that would hide them
 * (`'# %s'`) refuses no less.
 */
function printedBy(segment) {
    const [name = '', ...rest] = commandWords(segment);
    if (basename(name) === 'echo') {
        let escapes = false;
        let newline = true;
        while (/^-[neE]+$/.test(rest[0] ?? '')) {
            const option = rest.shift();
            escapes ||= option.includes('e');
            newline &&= !option.includes('n');
        }
        const joined = rest.join(' ');
        const { text, stopped } = escapes ? decodeEscapes(joined, ECHO_ESCAPES) : { text: joined, stopped: false };
        return { text, end: newline && !stopped ? '\n' : '' };
    }
    if (basename(name) !== 'printf') return null;
    if (rest[0] === '--') rest.shift();
    // `printf -v NAME FORMAT` prints nothing, but it is read as though it did: that can only refuse more.
    if (rest[0] === '-v') rest.splice(0, 2);
    const [format = '', ...args] = rest;
    return { text: printfOutput(format, args), end: '', operands: args.filter((a) => !a.startsWith('-')).join(' ') };
}

/**
 * The texts the command line feeds a shell or Python that reads its program
 * from stdin: its own heredoc and here-string, those of the commands piped
 * into it (`cat <<'EOF' | bash`), and what `echo` and `printf` print into it.
 * They are read one after another, so with several the whole is also read, both
 * a text to a line (`{ echo 'cd /tmp'; echo 'git diff -- x .env'; } | sh`) and
 * exactly as printed, where `echo -n` or `printf` leaves a line unfinished for
 * the next to complete. A segment that does not feed it may be among
 * them, so the exact text is also read from after each unfinished line.
 */
function fedTexts(words, feeders) {
    const program = [];
    const exact = [];
    const alone = [];
    let printedLength = 0;
    for (const segment of new Set([words, ...feeders])) {
        spend();
        const printed = printedBy(segment);
        printedLength += printed?.text.length ?? 0;
        if (printedLength > MAX_PRINTED) throw tooMuchPrinted();
        const { heredocBody, hereString } = segment;
        for (const [text, end] of [[heredocBody, ''], [hereString, '\n'], [printed?.text, printed?.end]]) {
            if (text === undefined) continue;
            program.push(text);
            exact.push(text + end);
        }
        if (printed?.operands) alone.push(printed.operands);
    }
    if (program.length > 1) {
        alone.push(program.join('\n'));
        for (let i = 0; i < exact.length; i++) {
            spend();
            if (i === 0 || !exact[i - 1].endsWith('\n')) alone.push(exact.slice(i).join(''));
        }
    }
    return [...program, ...alone];
}

function checkSegment(words, state) {
    spend();
    const { stdinFrom, hereString, heredocBody } = words;
    // `${NAME:=value}` (also `${NAME=value}`) assigns NAME wherever it is
    // expanded, and under `set -a` exports it: `: ${GIT_EXTERNAL_DIFF:=./x}`.
    if (state.allexport && [...words, hereString, heredocBody].some((a) => typeof a === 'string' && /\$\{[^}]*=/.test(a))) {
        return blockAllexportSetter('${NAME:=value}');
    }
    for (const a of [...words, hereString, heredocBody]) {
        if (typeof a !== 'string') continue;
        for (const [, name] of a.matchAll(/\$\{(\w+):?=/g)) reassignExported(state, name, null);
    }
    let w = words.slice();
    const inlineEnv = {};
    // The same NAME=value words in the order written: inlineEnv keeps only the
    // last value of each name, and bash builds a `+=` value from the ones before it.
    const assignments = [];
    // A chdir wrapper (`env -C DIR`) moves the command out of the shell's directory.
    let chdir = false;
    // Set once the segment runs through xargs: xargs appends words it reads at
    // run time, so no argument check below sees the real command line.
    let xargsFed = false;
    for (;;) {
        while (w.length && (isAssignment(w[0]) || KEYWORDS.has(w[0]) || w[0] === 'function' || w[0] === 'coproc')) {
            if (isAssignment(w[0])) {
                const eq = w[0].indexOf('=');
                inlineEnv[w[0].slice(0, eq)] = w[0].slice(eq + 1);
                assignments.push(w[0]);
            }
            // `function NAME { CMD; }`: the body follows the name. `coproc NAME { CMD; }`
            // names a compound command; `coproc CMD` runs CMD.
            if (w[0] === 'function' || (w[0] === 'coproc' && w[2] === '{')) w.shift();
            if (LOOP_OPENERS.has(w[0])) state.functionCalls.seen = true;
            w.shift();
        }
        // A loop runs its commands again after its last one, with what that pass
        // exported, so checkCommand() reads the line again as for a function call.
        // `while` and `until` are keywords, skipped above; `for` and `select` stand here.
        if (LOOP_OPENERS.has(w[0])) state.functionCalls.seen = true;
        // A call of a function that runs git or a pre-approved check: a variable in
        // front of it reaches what the body runs, so it is recorded as exported, and
        // checkCommand() reads the line again with it. Read before the wrappers
        // below, since a function may be named like one (`nice`, `env`). With a trap
        // set, any function may call `exit`, which hands the variable to the action.
        if (state.gitFunctions.has(w[0]) || (state.functionCalls.trapSet && state.functions.has(w[0]))) {
            for (const [name, value] of Object.entries(inlineEnv)) recordExported(state, name, value);
            state.functionCalls.seen = true;
        }
        // Any function of the line may run gh, so a GH_REPO in front of the call counts for all of them.
        if (state.functions.has(w[0])) forgetGhRepo(state, inlineEnv);
        // `GIT_CONFIG_COUNT[0]=0` is an assignment too (isAssignment() reads no subscript).
        // `NAME[0]=x` sets NAME itself, and it keeps its export.
        const element = w.length ? /^(\w+)\[[^=]*\]\+?=/.exec(w[0]) : null;
        if (element) reassignExported(state, element[1], null);
        if (w.length && /^\w*GIT_CONFIG\w*\[[^=]*\]\+?=/.test(w[0])) return blockSettingsEnvOverwrite(w[0]);
        // `PATH[0]=planted` assigns PATH itself the same way.
        const subscripted = w.length ? /^([^=]*\[[^=]*\]\+?)=/.exec(w[0]) : null;
        if (subscripted && CONFIG_REACH_ENV.test(subscripted[1])) return blockConfigReach(w[0]);
        if (!w.length) {
            // Only assignments: they set shell variables, and an exported one keeps its export.
            // After `set -a` every one is exported, as `export NAME=value` would (see setsAllexport()).
            for (const [k, v] of Object.entries(inlineEnv)) {
                if (state.allexport) recordExported(state, k, v);
                reassignExported(state, k, v);
            }
            const name = Object.keys(inlineEnv).find((k) => k.includes('GIT_CONFIG'));
            if (name !== undefined) return blockSettingsEnvOverwrite(`${name}=${inlineEnv[name]}`);
            // `HOME=planted;` / `PATH=planted:$PATH;` reach every later git.
            const reach = Object.keys(inlineEnv).find((k) => CONFIG_REACH_ENV.test(k));
            if (reach !== undefined) return blockConfigReach(`${reach}=${inlineEnv[reach]}`);
            return null;
        }
        // A command name the shell builds into a checked one (#124). Braces are
        // refused: `{git,diff} --no-index a b` is `git diff --no-index a b`, and
        // the words they add are not modelled. A wildcard in a path is read as
        // the one checked program it can match, so the rules below apply to it.
        const built = builtNames(w[0], true);
        if (built.braces) {
            const reach = built.names.length
                ? `can expand to \`${built.names[0]}\`, which this hook checks`
                : 'has more brace forms than this hook reads, so it can expand to any command this hook checks';
            return block(
                `Blocked: \`${w[0]}\` is a command name the shell expands with its braces before running it, and it ` +
                    `${reach} only when the name is spelled out. Spell the name out.`
            );
        }
        if (built.names.length > 1) {
            return block(
                `Blocked: \`${w[0]}\` is a wildcard the shell matches against the disk before running it, and it can ` +
                    `match ${built.names.map((n) => `\`${n}\``).join(', ')}, which this hook checks. Spell the name out.`
            );
        }
        if (built.names.length) w = [built.names[0], ...w.slice(1)];
        const cmd = basename(w[0]);
        if (PRIVILEGE.has(cmd)) {
            return block(`Blocked: \`${cmd}\` (privilege escalation) is never run by agents in this repository.`);
        }
        if (!WRAPPERS.has(cmd)) break;
        w = expandWrapperOptions(cmd, w);
        // `env -S 'gh pr create'` / `--split-string=...` runs a command string.
        // Only env's own leading options and NAME=value words are scanned; the
        // wrapped command's arguments (e.g. `--title -Sx`) are not env options.
        if (cmd === 'env') {
            for (let k = 1; k < w.length; k++) {
                const a = w[k];
                if (isAssignment(a)) continue;
                if (!a.startsWith('-')) break; // first word of the wrapped command
                // `env -u GIT_CONFIG_COUNT git ...` removes the GIT_CONFIG_*
                // settings env (.claude/settings.json) for the command it runs.
                const unsetName =
                    a === '-u' || a === '--unset'
                        ? w[k + 1]
                        : /^-u./.test(a)
                          ? a.slice(2)
                          : a.startsWith('--unset=')
                            ? a.slice(8)
                            : undefined;
                if (unsetName !== undefined && removesSettingsEnv(unsetName)) {
                    return blockSettingsEnvRemoval(`env -u ${unsetName}`);
                }
                // `env -i` / `--ignore-environment` / a lone `-` drop the whole
                // environment, the settings env with it; git is refused below.
                if (a === '-i' || a === '--ignore-environment' || a === '-') {
                    state = Object.assign(Object.create(state), { envCleared: true });
                }
                if (['-u', '--unset', '-C', '--chdir', '-a', '--argv0'].includes(a)) {
                    if (a === '-C' || a === '--chdir') chdir = true;
                    k++;
                    continue;
                }
                if (/^-C./.test(a) || a.startsWith('--chdir=')) chdir = true;
                let script = null;
                let rest = k + 1;
                if (a === '-S' || a === '--split-string') {
                    script = w[k + 1] ?? '';
                    rest = k + 2;
                } else if (a.startsWith('--split-string=')) script = a.slice(15);
                else if (/^-S./.test(a)) script = a.slice(2);
                if (script === null) continue;
                // Check the string on its own, then as the head of the command
                // that still has the remaining words appended. `env -C DIR -S`
                // runs it in DIR.
                const from = chdir ? Object.assign(Object.create(state), { cwd: null }) : state;
                const alone = checkCommand(script, from);
                if (alone) return alone;
                const head = tokenize(script).flat();
                // An option at the start of the string is an env option
                // (`env -S "-i git log"`), so check it with env in front.
                if (head.length && head[0].startsWith('-')) head.unshift('env');
                return checkSegment(carryInput(words, [...head, ...w.slice(rest)]), from);
            }
        }
        // bash's `exec -c` clears the environment just as `env -i` does. The
        // options are already one letter each (`exec -cl` is `-c -l`). A `-c`
        // after `--` is the command exec runs, never git, so the scan does not
        // stop at `--`: reading one there can only refuse more.
        if (cmd === 'exec') {
            for (let k = 1; k < w.length && w[k].startsWith('-'); k++) {
                if (w[k] === '-a') k++;
                else if (w[k] === '-c') state = Object.assign(Object.create(state), { envCleared: true });
            }
        }
        // Look through the wrapper to the command it runs: skip its own options
        // (and their values), NAME=value words, and operands such as timeout's duration.
        const idx = wrappedIndex(cmd, w);
        for (const x of w.slice(1, idx === -1 ? w.length : idx)) {
            if (isAssignment(x)) {
                const eq = x.indexOf('=');
                inlineEnv[x.slice(0, eq)] = x.slice(eq + 1);
                assignments.push(x);
            }
        }
        // The `time` keyword also runs a statement of assignments alone, which set
        // shell variables as on their own line (`time HOME=planted; git log -p`, #254).
        if (idx === -1 && cmd === 'time') {
            w = [];
            continue;
        }
        if (idx === -1) return null;
        // `setpriv --reset-env` (no root needed) clears the environment too,
        // keeping only TERM and resetting PATH, HOME and the user names.
        // expandWrapperOptions has already spelled `--reset` out in full.
        if (cmd === 'setpriv' && w.slice(1, idx).includes('--reset-env')) {
            state = Object.assign(Object.create(state), { envCleared: true });
        }
        // chroot changes to its new root, nsenter can enter another mount namespace
        // or working directory, and unshare -w/--wd/-R/--root moves too.
        if (cmd === 'chroot' || cmd === 'nsenter') chdir = true;
        if (cmd === 'unshare' && w.slice(1, idx).some((a) => /^(?:-[wR]|--wd|--root)(?:=|$)|^-[wR]./.test(a))) chdir = true;
        // `watch CMD...` joins its words and runs them with `sh -c` (with -x it runs
        // them directly; the words are also looked through below, so both readings
        // are checked). `flock FILE -c CMD` runs CMD with `sh -c`.
        // A variable written in front is in the environment of that command, so
        // it is recorded as exported, as for eval below.
        const inner = () => {
            for (const [name, value] of Object.entries(inlineEnv)) recordExported(state, name, value);
            forgetGhRepo(state, inlineEnv);
            return Object.assign(Object.create(state), chdir ? { cwd: null } : {});
        };
        if (cmd === 'watch') {
            const r = checkCommand(w.slice(idx).join(' '), inner());
            if (r) return r;
        } else if (cmd === 'flock' && (w[idx] === '-c' || w[idx] === '--command')) {
            return checkCommand(w[idx + 1] ?? '', inner());
        }
        if (cmd === 'xargs') xargsFed = true;
        w = w.slice(idx);
    }

    const cmd = basename(w[0]);
    const args = w.slice(1);
    // `HOME=planted git diff`, `env PATH=planted:$PATH git log`. Git run with a
    // cleared environment (`env -i PATH=/usr/bin git`) is refused below for that.
    const reach = Object.keys(inlineEnv).find((k) => CONFIG_REACH_ENV.test(k));
    if (reach !== undefined && !(state.envCleared && cmd === 'git')) {
        return blockConfigReach(`${reach}=${inlineEnv[reach]} ${cmd}`);
    }
    // `printf '%s\n' --output=FILE | xargs git log`, `printf '%s\n' +n -c CMD | xargs bash -n`
    // and `echo https://api.tailscale.com/... | xargs curl` reach commands with
    // arguments this hook never sees, under the allow rules and checks below.
    if (xargsFed && XARGS_OPAQUE(cmd) && !PRIVILEGE.has(cmd)) {
        return block(
            `Blocked: \`xargs ${cmd}\`; xargs adds arguments read at run time, so this hook cannot check the ` +
                `${cmd} command line the allow rules pre-approve. Write the ${cmd} command out in full instead.`
        );
    }
    // A command run from another directory (env -C, or an earlier cd out of the project) is not "in the project".
    const here = chdir ? Object.assign(Object.create(state), { cwd: null }) : state;
    // Nested analysis (`bash -c '...'`, `eval`) sees this segment's directory, but
    // a directory change stays inside it, as in a real subshell. eval, source
    // and a trap action run in this shell, so what turns allexport on in their
    // text (`eval 'set -a'`) and what they export (`eval 'export GIT_X=y'`)
    // holds for the rest of the line. Both are read so for every nested text,
    // `bash -c` included, which only refuses more: the export map is shared,
    // and allexport set on in a child is set on here, while `set +a` there
    // leaves it as it is. A variable written in front of the command
    // (`LD_PRELOAD=x eval 'git log'`) is in the environment of what its text
    // runs, so it is recorded as exported, and stays so for the rest of the
    // line, which only refuses more. A GH_REPO naming another repository, in front
    // of the command or set in its text, is treated the same way (forgetGhRepo()).
    const nested = () => {
        state.exportedEnv ??= {};
        for (const [name, value] of Object.entries(inlineEnv)) recordExported(state, name, value);
        forgetGhRepo(state, inlineEnv);
        const child = Object.assign(Object.create(here), { nestedText: true });
        Object.defineProperty(child, 'allexport', {
            get: () => state.allexport,
            set: (on) => {
                if (on) state.allexport = true;
            },
        });
        return child;
    };
    const env = { ...(state.exportedEnv ?? {}), ...inlineEnv };
    // A write redirection on a pre-approved checker or test command; see approvedRunnerRedirectRefusal().
    const runner = approvedRunner(cmd, args);
    if (runner !== null) {
        const written = approvedRunnerRedirectRefusal(runner, words.outs);
        if (written) return written;
        const loaded = approvedRunnerEnvRefusal(runner, env);
        if (loaded) return loaded;
    }

    // `set -a` (allexport) exports every variable assigned after it, so a plain
    // `GIT_EXTERNAL_DIFF=/tmp/evil;` reaches a later git like an export. It stays
    // exported after `set +a`, so only later assignments stop being recorded.
    if (cmd === 'set') {
        const on = setsAllexport(args);
        if (on !== null) state.allexport = on;
    }
    // `shopt -so allexport` (also `shopt -s -o allexport`) is `set -a` too.
    if (cmd === 'shopt' && shoptSetsAllexport(args)) state.allexport = true;
    // Under `set -a` the variable a builtin other than an assignment or
    // declare sets is exported as well: `read`, `printf -v`, `for`, `getopts`
    // and the rest below. Their names are not followed, so they are refused.
    if (state.allexport && setsVariable(cmd, args)) return blockAllexportSetter(cmd);
    // Without it, an already exported name they set keeps its export, with a
    // value this hook does not read. `-aNAME` and `-vNAME` hold the name too.
    if (setsVariable(cmd, args)) {
        for (const a of args) {
            const name = /^(?:-[A-Za-z]*?[av])?([A-Za-z_]\w*)/.exec(a)?.[1];
            if (name !== undefined) reassignExported(state, name, null);
        }
    }

    // A nameref (`declare -n r=GIT_CONFIG_COUNT`) makes a later `unset r`
    // remove the variable it points to, and `unset r` itself looks harmless.
    // Refuse a nameref whose target contains GIT_CONFIG or is not a plain
    // word (`declare -n q=$v`), and one with no target given (`declare -n r`
    // takes r's current value, and a later `r=NAME` sets the target).
    if ((cmd === 'declare' || cmd === 'typeset' || cmd === 'local') && args.some((a) => /^-[a-zA-Z]*n/.test(a))) {
        const ref = args.find((a) => !a.startsWith('-') && (!a.includes('=') || removesSettingsEnv(a.slice(a.indexOf('=') + 1))));
        if (ref !== undefined) return blockSettingsEnvRemoval(`${cmd} -n ${ref}`);
        // `declare -n V=G; declare -n V+=IT_DIR` appends to the target V already
        // holds, so the word does not show what V ends up pointing at (#345).
        const appended = args.find((a) => !a.startsWith('-') && /^[^=]*\+=/.test(a));
        if (appended !== undefined) return blockAppendedNameref(`${cmd} -n ${appended}`);
        // `declare -n r=HOME; r=/tmp` assigns HOME through the reference.
        const reach = args.find((a) => !a.startsWith('-') && a.includes('=') && CONFIG_REACH_ENV.test(a.slice(a.indexOf('=') + 1)));
        if (reach !== undefined) return blockConfigReach(`${cmd} -n ${reach}`);
        // `declare -n V=GIT_EXTERNAL_DIFF; export V=./x` sets the risky variable
        // through the reference, under a name no later check sees (#345). Every
        // operand has an `=` here: one without it was refused as `ref` above.
        const risky = args.find((a) => {
            const target = a.slice(a.indexOf('=') + 1);
            return !a.startsWith('-') && (riskyVariable({ [target]: null }) !== undefined || RUFF_WRITE_ENV.test(target));
        });
        if (risky !== undefined) return blockRiskyNameref(`${cmd} -n ${risky}`);
    }
    // `declare +x NAME` un-exports NAME, as `export -n NAME` does; both are
    // recorded so the GIT_CONFIG_* rule in checkGit() refuses a later git.
    // `local -x` exports too.
    if (cmd === 'export' || ((cmd === 'declare' || cmd === 'typeset' || cmd === 'local') && args.some((a) => /^[-+][a-zA-Z]*x/.test(a)))) {
        for (const a of args) {
            if (a.startsWith('GH_REPO=')) state.exportedGhRepo = a.slice(8);
            // `export GH_REPO+=X` appends to a value this hook may not know: no known repository.
            if (a.startsWith('GH_REPO+=') && a !== 'GH_REPO+=') state.exportedGhRepo = null;
            // `export NAME` without a value exports an earlier assignment: value unknown (null).
            // `export NAME+=value` appends to NAME; it is kept as `NAME+`, which riskyEnv() reads as NAME.
            const eq = a.indexOf('=');
            const name = eq === -1 ? a : a.slice(0, eq);
            if (name === 'GH_REPO' || name === 'GH_REPO+') state.ghRepoExported = true;
            // `eval 'export GH_REPO=other/x'` holds for the line around the eval too, and
            // `export GH_REPO=other/x` for a function or trap action written before it.
            if (ghRepoReachesOtherText(state) && eq !== -1) forgetGhRepo(state, { [name]: a.slice(eq + 1) });
            // `export HOME=planted`, `declare -x PATH=planted:$PATH`.
            if (eq !== -1 && CONFIG_REACH_ENV.test(name)) return blockConfigReach(`${cmd} ${a}`);
            recordExported(state, name, eq === -1 ? null : a.slice(eq + 1));
        }
        // A `local` GH_REPO ends with its function: no known repository.
        if (cmd === 'local' && args.some((a) => /^GH_REPO(\+?=|$)/.test(a))) state.exportedGhRepo = null;
        // `local` goes on to the checks on the names it sets, below.
        if (cmd !== 'local') return null;
    }
    if (cmd === 'declare' || cmd === 'typeset' || cmd === 'local' || cmd === 'readonly') {
        // Under `set -a` the variable these create is exported too, and without
        // it an already exported name stays exported.
        for (const a of args) {
            if (assignedName(a) === null) continue;
            const name = a.slice(0, a.indexOf('='));
            const value = a.slice(a.indexOf('=') + 1);
            if (state.allexport) recordExported(state, name, value);
            reassignExported(state, name, value);
        }
        // `declare $v=0` sets the name $v holds: refused like `unset $v`.
        const op = args.find((a) => assignedName(a) !== null && removesSettingsEnv(assignedName(a)));
        if (op !== undefined) return blockSettingsEnvOverwrite(`${cmd} ${op}`);
        // `typeset PATH=planted`, `readonly HOME=planted`.
        const reachOp = args.find((a) => assignedName(a) !== null && CONFIG_REACH_ENV.test(assignedName(a)));
        if (reachOp !== undefined) return blockConfigReach(`${cmd} ${reachOp}`);
    }
    if (cmd === 'cd' || cmd === 'pushd') {
        state.cwd = cdTarget(args, state);
        return null;
    }
    if (cmd === 'popd') {
        state.cwd = null;
        return null;
    }
    if (cmd === 'gh') {
        // `GH_REPO+=X gh ...` (an assignment the shared reader reads since akmods
        // 9d62f85) appends to a value this hook may not know: no known repository.
        const appended = Object.hasOwn(inlineEnv, 'GH_REPO+') && inlineEnv['GH_REPO+'] !== '';
        const exportedRepo = state.functionCalls.ghRepoUnknown ? null : state.exportedGhRepo;
        const envRepo = appended ? null : (inlineEnv.GH_REPO ?? exportedRepo ?? null);
        return checkGh(args, envRepo);
    }
    // `unset GIT_CONFIG_COUNT` removes the settings env for every later command,
    // and so do `unset ${!GIT_CONFIG@}` and `v=GIT_CONFIG_COUNT; unset $v`.
    if (cmd === 'unset') {
        const name = args.find(removesSettingsEnv);
        if (name !== undefined) return blockSettingsEnvRemoval(`unset ${name}`);
    }
    // Other builtins set a variable as a statement too, and an exported one
    // keeps its export: `printf -v NAME`, `read NAME`, `mapfile NAME` /
    // `readarray NAME`, the loop variable of `for NAME in` / `select NAME in`,
    // `getopts OPTS NAME` and `let NAME=` (an arithmetic assignment). The name is refused as for
    // unset; a `printf -v` with no name is refused too. Every operand of read
    // and mapfile is read as a name, so an option value that is not a plain
    // word (`read -p 'Name: ' x`) is refused as well. A `let` expression is
    // refused when it contains GIT_CONFIG or a `$` (`let $v=0`). The same
    // builtins assigning HOME, XDG_CONFIG_HOME or PATH (`read HOME <<< planted`)
    // are refused as for `HOME=planted;`, and so are those giving an integer
    // variable of this line a value, which bash evaluates as arithmetic
    // (`declare -i n; read n <<< HOME=5`, #251).
    const { integers } = state;
    if (cmd === 'printf' && args.length && args[0].startsWith('-v')) {
        const name = args[0] === '-v' ? args[1] : args[0].slice(2);
        if (name === undefined || removesSettingsEnv(name)) return blockSettingsEnvOverwrite(`printf -v ${name ?? ''}`);
        if (CONFIG_REACH_ENV.test(name)) return blockConfigReach(`printf -v ${name}`);
        if (integers.has(name)) return blockIntegerValue(`printf -v ${name}`);
    }
    if (cmd === 'read' || cmd === 'mapfile' || cmd === 'readarray') {
        // `read -aNAME` (also `-raNAME`) holds the array's name in the option word.
        const names = cmd === 'read' ? args.map((a) => /^-[A-Za-z]*?a(.+)/s.exec(a)?.[1] ?? a) : args;
        const name = names.find(removesSettingsEnv);
        if (name !== undefined) return blockSettingsEnvOverwrite(`${cmd} ${name}`);
        const reach = names.find((a) => CONFIG_REACH_ENV.test(a));
        if (reach !== undefined) return blockConfigReach(`${cmd} ${reach}`);
        const integer = names.find((a) => integers.has(a));
        if (integer !== undefined) return blockIntegerValue(`${cmd} ${integer}`);
    }
    // With no name, read fills REPLY and mapfile / readarray fill MAPFILE, and
    // select puts the line it reads in REPLY. Options are not parsed to tell
    // whether a name is given, so any of these is refused.
    const filled = { read: 'REPLY', select: 'REPLY', mapfile: 'MAPFILE', readarray: 'MAPFILE' };
    if (Object.hasOwn(filled, cmd) && integers.has(filled[cmd])) return blockIntegerValue(`${cmd} (${filled[cmd]})`);
    if ((cmd === 'for' || cmd === 'select') && removesSettingsEnv(args[0] ?? '')) {
        return blockSettingsEnvOverwrite(`${cmd} ${args[0]}`);
    }
    // A loop with no name tests the text "undefined", which is not one of the names.
    if ((cmd === 'for' || cmd === 'select') && CONFIG_REACH_ENV.test(args[0])) {
        return blockConfigReach(`${cmd} ${args[0]}`);
    }
    if ((cmd === 'for' || cmd === 'select') && integers.has(args[0])) return blockIntegerValue(`${cmd} ${args[0]}`);
    // A loop variable that is a nameref is pointed at each listed word in turn,
    // so `for V in GIT_DIR` retargets it without a declare (#345).
    if ((cmd === 'for' || cmd === 'select') && state.namerefs.has(args[0])) return blockNamerefLoop(`${cmd} ${args[0]}`);
    if (cmd === 'let') {
        const expr = args.find((a) => a.includes('GIT_CONFIG') || a.includes('$'));
        if (expr !== undefined) return blockSettingsEnvOverwrite(`let ${expr}`);
        for (const a of args) {
            const r = checkArithmetic(a, `let ${a}`);
            if (r) return r;
        }
    }
    // bash reads getopts' own options with getopt, so a leading `--` moves
    // OPTSTRING and NAME one word on (`getopts -- ab PATH`). Every operand is
    // read as the name, as for read and mapfile.
    if (cmd === 'getopts' && args.length > 1) {
        if (args.some(removesSettingsEnv)) return blockSettingsEnvOverwrite(`getopts ${args.join(' ')}`);
        if (args.some((a) => CONFIG_REACH_ENV.test(a))) return blockConfigReach(`getopts ${args.join(' ')}`);
    }
    // `wait -p NAME` unsets NAME before it assigns it, and with no job to wait
    // for leaves it unset (`wait -p PATH`). bash reads wait's options with
    // getopt, which stops at the first operand and takes -p's value attached
    // (`-pPATH`), as the next word, or clustered after -f and -n (`-fnp PATH`).
    // A value taken from the next word is not that operand, so a later -p is
    // still read; every -p value is checked. The subscript of an array name is
    // arithmetic, as in `a[HOME=1]=x`: `wait -n -p 'a[HOME=1]'` assigns HOME (#260).
    if (cmd === 'wait') {
        for (const name of waitNames(args)) {
            const sub = subscriptOf(name);
            const assigned = sub?.name ? checkArithmetic(sub.expr, `wait -p ${name}`) : null;
            if (assigned) return assigned;
            if (removesSettingsEnv(name)) return blockSettingsEnvOverwrite(`wait -p ${name}`);
            if (CONFIG_REACH_ENV.test(name)) return blockConfigReach(`wait -p ${name}`);
        }
    }
    if (cmd === 'git') {
        const refusal = checkGit(args, inlineEnv, state.exportedEnv ?? {}, here);
        if (refusal) return refusal;
        // Redirections written on git itself; see gitRedirectRefusal().
        if (!state.envCleared) return gitRedirectRefusal(words.outs, stdinFrom);
        return block(
            'Blocked: `env -i` (`--ignore-environment`, a lone `-`), `exec -c` and `setpriv --reset-env` run git without the GIT_CONFIG_* settings env in ' +
                '.claude/settings.json that stops a committed repository folder from running a program. ' +
                'Run git without clearing the environment.'
        );
    }
    if (cmd === 'node' || cmd === 'nodejs') return checkNode(cmd, args, env);
    if (isPython(cmd)) return checkPython(cmd, args, env, words, here);
    if (isPytest(cmd)) return checkPytest(args, env, here);
    if (cmd === 'coverage') return checkCoverage(args, env, here, words);
    if (isChecker(w[0])) return checkUpstreamCheck(args, env, `Running ${w[0]}`);
    if (isProtected(w[0])) return blockProtected(`Running ${w[0]}`);
    if (cmd === 'source' || cmd === '.') {
        if (args.some(isProtected)) return blockProtected(`Sourcing ${args.find(isProtected)}`);
        // `source /dev/stdin <<<'git diff HEAD >.env'` runs the here-string in
        // this shell as eval runs its text, so that text is read the same way,
        // and text this hook cannot read is refused (#291). Only the file
        // operand counts; later words are the script's arguments.
        const file = args[0] === '--' ? args[1] : args[0];
        if (file === undefined || !STDIN_OPERAND.test(file)) return null;
        const text = sourcedStdinText(file, words, state.line);
        if (text === undefined) return blockUnreadableSourcedStdin(`${cmd} ${args.join(' ')}`);
        // Its cd or pushd runs in this shell, but nested() gives the text a
        // child state, so the outer line would still read the old folder: the
        // folder is unknown from here on, as after `eval 'cd DIR'`.
        if (tokenize(text).some(changesDirectory)) state.cwd = null;
        const inner = checkCommand(text, nested());
        if (inner) return inner;
        return holdsGit(text, state.gitFunctions, 0, true) ? evalRedirectRefusal(words.outs, stdinFrom, 'a source') : null;
    }
    if (cmd === 'find') return checkFindExec(args, nested());
    if (cmd === 'shellcheck') {
        return (
            checkSecretFileRead(cmd, args, stdinFrom, true) ??
            checkCheckerOutside(cmd, args, stdinFrom, here) ??
            checkCheckSourced(args) ??
            checkShellcheckOpts(assignments, here)
        );
    }
    if (SHELLS.has(cmd)) {
        // `bash -n` is pre-approved in .claude/settings.json because -n parses a
        // script without running it, but a later `+n` or `+o noexec` turns -n off
        // again: `bash -n +n -c 'cmd'` runs cmd with no prompt. Refuse any word
        // beginning with + in a -n invocation, and any word bash could rewrite
        // into one first (`{+,+}n`, `?n` beside a file named +n, `$X`).
        if (args.some((a) => /^-[a-zA-Z]*n[a-zA-Z]*$/.test(a))) {
            const bad = args.find((a) => a.startsWith('+') || /[{}*?[$`]/.test(a));
            if (bad !== undefined) {
                return block(
                    `Blocked: \`${cmd} -n ... ${bad}\`; -n only parses a script, and +n or +o noexec turns that off ` +
                        'so the command would run under the syntax-check allow rule. Check syntax with `bash -n FILE` only; ' +
                        'run a script as itself so the permission rules see it.'
                );
            }
        }
        // fish takes code from -c/--command and -C/--init-command (each may repeat,
        // with the value attached or in the next word); every one of them runs.
        // Other shells run the first non-option word after -c
        // (`sh -c -- 'cmd'`, `sh -c -x 'cmd'`).
        let scripts;
        // `bash -a -c '...'` starts the child with allexport on, so its text
        // exports as after `set -a`, also when it comes in on stdin.
        let armed = false;
        // The words -o and -O take as their values are no script and no operand.
        const values = shellOptionValues(args);
        const isOption = (a, i) => values.has(i) || a.startsWith('-') || /^\+[a-zA-Z]+$/.test(a);
        if (cmd === 'fish') scripts = fishScripts(args);
        else {
            const c = args.findIndex((a) => /^-[a-zA-Z]*c[a-zA-Z]*$/.test(a));
            const at = c === -1 ? -1 : args.findIndex((a, i) => i > c && !isOption(a, i));
            scripts = at === -1 ? [] : [args[at]];
            // zsh and ksh take the option name attached (`-c -oerrexit 'cmd'`), so
            // the word bash reads as -o's value is their script: check it too.
            const plain = c === -1 ? undefined : args.slice(c + 1).find((a) => !a.startsWith('-'));
            if (plain !== undefined && plain !== args[at]) scripts.push(plain);
            // bash also reads its options from SHELLOPTS in its environment
            // (`env SHELLOPTS=allexport bash -c ...`); any value counts.
            armed = shellSetsAllexport(at === -1 ? args : args.slice(0, at)) || Object.keys(env).some((k) => SHELLOPTS_ENV.test(k));
        }
        const child = () => (armed ? Object.create(nested(), { allexport: { value: true, writable: true } }) : nested());
        for (const script of scripts) {
            // `bash -c "$(cat install.sh)"`: the whole script text is the installer.
            if (/^\$\([\s\S]*\)$|^`[\s\S]*`$/.test(script.trim()) && extractSubstitutions(script).some(readsProtected)) {
                return blockProtected(`\`${cmd} -c\` reading a protected script`);
            }
            const r = checkCommand(script, child());
            if (r) return r;
        }
        // A -c after the first operand is only a positional parameter: the operand
        // is the script file, read (and printed on a parse error) like any other.
        if (scripts.length && leadingCIndex(args) !== -1) return null;
        // Without -c the shell reads its script from an operand or stdin, and
        // prints the lines it cannot parse, under `bash -n` with no prompt.
        // The stdin word is refused when bash expands it (`bash -n < .e*`).
        const secret = checkSecretFileRead(cmd, args, stdinFrom);
        if (secret) return secret;
        // `bash -n file` only parses the file; any other shell invocation runs it.
        const syntaxOnly = args.some((a) => /^-[a-zA-Z]*n[a-zA-Z]*$/.test(a));
        // `bash -n` prints the line it cannot parse, so a file outside the
        // checkout that no secret list names (`~/.pypirc`, `/tmp/x`, `../x`,
        // `<../x`) shows its lines as shellcheck's would: the same location
        // rule holds. A positional parameter after the script, or an option
        // value such as `-o posix`, is read as a path too; that only refuses more.
        if (syntaxOnly) {
            const outside = checkCheckerOutside(cmd, args, stdinFrom, here);
            if (outside) return outside;
        }
        const target = args.find(isProtected);
        if (!syntaxOnly && target !== undefined) return blockProtected(`\`${cmd} ${target}\``);
        // No script operand, one that is stdin itself (`bash /dev/stdin`), or -s,
        // which makes the operands positional parameters: the shell reads its
        // program from stdin (`cat install.sh | bash`, `bash -s x < install.sh`).
        const operand = args.find((a, i) => !isOption(a, i));
        if (!syntaxOnly && (args.some((a) => /^-[a-zA-Z]*s[a-zA-Z]*$/.test(a)) || operand === undefined || STDIN_FD0.test(operand))) {
            const feeders = pipeFeeders(words);
            // `bash <<< "$(cat install.sh)"`: the here-string expands to the installer.
            const reads =
                (hereString !== undefined && extractSubstitutions(hereString).some(readsProtected)) ||
                (stdinFrom !== undefined && isProtected(stdinFrom));
            if (reads) return blockProtected(`\`${cmd}\` reading a protected script on stdin`);
            // Text the line feeds the shell is a script it runs. It is judged
            // before the feeders' own words: isProtected() counts any word with a
            // brace, so it refuses every `{ ...; } | sh`, and a refusal of the
            // text itself names the real reason.
            for (const text of fedTexts(words, feeders)) {
                const r = checkCommand(text, child());
                if (r) return r;
            }
            if (feeders.some(segmentReadsProtected)) return blockProtected(`\`${cmd}\` reading a protected script on stdin`);
        }
        return null;
    }
    if (cmd === 'eval') {
        const text = evalText(args);
        const inner = checkCommand(text, nested());
        if (inner) return inner;
        // Read after the text, so a function it defines is known (`eval 'f() { git diff HEAD; }'; eval f >.env`).
        return holdsGit(text, state.gitFunctions, 0, true) ? evalRedirectRefusal(words.outs, stdinFrom) : null;
    }
    // A trap action runs in this shell, before every simple command for DEBUG:
    // `trap 'exec <.env' DEBUG; git log --stdin` opens the file for that git.
    // The action is read as a command line of its own. It runs later, with what the
    // rest of the line exports, so checkCommand() reads the line again with that,
    // as it does for a function call (#340).
    if (cmd === 'trap') {
        const action = trapAction(args);
        if (action !== undefined) {
            state.functionCalls.trapSet = true;
            state.functionCalls.seen = true;
            const r = checkCommand(action, nested());
            if (r) return r;
        }
    }
    // `GIT_EXTERNAL_DIFF=x exit` runs an EXIT trap with that variable.
    if (cmd === 'exit') {
        for (const [name, value] of Object.entries(inlineEnv)) recordExported(state, name, value);
    }
    if (cmd === 'systemctl') return checkSystemctl(args);
    if (cmd === 'service') return checkService(args);
    if (cmd === 'dnsmasq' || cmd === 'stubby') return checkDaemon(cmd, args);
    if (cmd === 'tailscaled') return block('Blocked: `tailscaled` is the host\'s Tailscale daemon; agents never start it.');
    if (cmd === 'tailscale') return checkTailscale(args);
    if (cmd === 'pkill' || cmd === 'killall') {
        return args.some((a) => MANAGED_UNIT.test(a))
            ? block(`Blocked: \`${cmd}\` of dnsmasq/stubby would stop or signal the host's DNS daemons.`)
            : null;
    }
    if (NET_CLIENTS.has(cmd)) return checkNetClient(cmd, args);
    if (cmd === 'systemd-run' || cmd === 'flatpak-spawn' || cmd === 'bwrap') {
        // They run a command outside this shell's cwd: look through to it.
        const isInteresting = (a) => isProtected(a) || namesCheckedOrDaemon(a);
        const at = args.findIndex(isInteresting);
        if (at !== -1) {
            const r = checkSegment(args.slice(at), Object.assign(Object.create(state), { cwd: null }));
            if (r) return r;
        }
        const target = args.find(isProtected);
        if (target !== undefined) return blockProtected(`\`${cmd} ${target}\``);
        // systemd-run hands its command to a service manager: a user service
        // starts in the home folder (or wherever --working-directory=DIR,
        // -p WorkingDirectory=DIR says) with a clean environment, so the
        // GIT_CONFIG_* settings env does not reach git and --setenv=HOME=DIR
        // plants a HOME no assignment check reads. flatpak-spawn --directory=DIR
        // and --env=VAR=VALUE, and bwrap --chdir DIR, do the same. Their options
        // are not modelled, so a command this hook checks is refused behind
        // them whatever its arguments (`systemd-run --user -P git diff --
        // .bashrc .ssh/id_ed25519` prints the key).
        const built = (a) => {
            const { braces, names } = builtNames(a);
            return braces || names.length > 0;
        };
        // A command string an argument carries (`script -qc 'git push'`,
        // `env -S 'git diff -- x .env'`) runs there too: refuse it when it
        // names a checked or protected command, or is refused on its own.
        // A string handed to a program that only prints or matches its
        // arguments (`echo 'git is great'`, `printf -- '...'`) is data, so a
        // word is not read as one when such a program comes right before it,
        // with only options between. Any other word between, such as an
        // option's value (`--unit echo script -qc '...'`), keeps the reading.
        const named = (piece) => Boolean(piece) && (isInteresting(piece) || built(piece));
        const builds = (word) => builtNames(word, true).names.length > 0;
        const data = (at) => {
            let i = at - 1;
            while (i >= 0 && args[i].startsWith('-')) i--;
            return i >= 0 && ARGUMENT_ONLY_PROGRAMS.has(args[i]);
        };
        const carries = (a, at) => {
            if (data(at)) return false;
            for (const text of commandStrings(a)) {
                spend();
                if (stringNamesCommand(text, named, builds)) return true;
                if (checkCommand(text, Object.create(state))) return true;
            }
            return false;
        };
        const direct = args.find((a) => isInteresting(a) || built(a));
        const carried = direct === undefined ? args.find((a, at) => carries(a, at)) : undefined;
        if (direct !== undefined || carried !== undefined) {
            const what =
                direct !== undefined
                    ? `${cmd} starts its command`
                    : `that word carries a command string naming a command this hook checks, and ${cmd} starts it`;
            return block(
                `Blocked: \`${cmd} ... ${direct ?? carried}\`; ${what} in a folder its options pick, or ` +
                    'as a service in the home folder, without the GIT_CONFIG_* settings env in ' +
                    '.claude/settings.json, so no check here can place what it reads. Run the command directly.'
            );
        }
        return null;
    }
    if (CONTAINER_ENTER.has(cmd)) return checkContainerEnter(cmd, args, state, words);
    if (CONTAINER_ENGINES.has(cmd)) {
        // `docker container exec ...` / `podman container run ...` are the long
        // forms of `exec` / `run`; judge them the same way.
        // Global options take values (`docker --host unix:///... exec`), so the
        // subcommand cannot be located by position: any word that is exactly
        // exec/attach (or run/create) counts. Fail closed.
        const sub = ['exec', 'attach', 'run', 'create'].find((word) => args.includes(word));
        // `exec`/`attach` reach long-lived containers, including the distrobox
        // container (distrobox containers are podman containers).
        if (sub === 'exec' || sub === 'attach') {
            return block(`Blocked: \`${cmd} ${sub}\` enters an existing container, possibly the real distrobox one; use \`${cmd} run\` with a throwaway container.`);
        }
        if (sub === 'run' || sub === 'create') {
            const refused = checkContainerRun(cmd, sub, args, here);
            if (refused) return refused;
        }
        // A container run that names a protected script is exempt only when it
        // is the e2e harness (a path containing tests/e2e).
        const named = args.find(isProtected);
        if (named !== undefined && !args.some((a) => /(^|\/)tests\/e2e(\/|$)/.test(a))) {
            return block(`Blocked: \`${cmd}\` with ${named} is not the tests/e2e harness; container runs of the installers are only allowed via tests/e2e.`);
        }
        return null;
    }
    return checkUnlistedProgram(w, inlineEnv, here, STDIN_IS_DATA.has(cmd) ? {} : words);
}
// ---------------------------------------------------------------------------
// Redirections that reach git: written on it, after a group that holds it,
// or opened for the whole shell by an exec (#272)
// ---------------------------------------------------------------------------

// A redirection target that is a descriptor number: `<&3`, or the move `<&3-`; fd 0 is stdin itself.
const DUP_FD = /^(?!0+-?$)\d+-?$/;

/**
 * Whether a write redirection's target is a path the shell opens for writing.
 * The shared reader keeps only the word after the operator, so `2>&1`, `>&2`
 * and `>&-` (which duplicate or close a descriptor) leave a number or `-`
 * here; those and /dev/null write no file.
 */
function writesPath(target) {
    return !/^\d+-?$/.test(target) && target !== '-' && target !== '/dev/null';
}

/**
 * Whether an input redirection from `target` could hand a command a file it
 * must not print: anything but /dev/null (or a descriptor number) that
 * leaves the checkout (`~`, an absolute path, a `..` step, a process
 * substitution), that bash rewrites first (`$`, a backtick, a wildcard, a
 * brace group), or that has the shape of a file holding secrets.
 */
function unsafeInputTarget(target) {
    if (target === '/dev/null' || target === '-' || /^\d+-?$/.test(target)) return false;
    if (/^[~/]/.test(target) || /[$`*?[]/.test(target) || /(?:^|\/)\.\.(?:\/|$)/.test(target)) return true;
    const forms = braceForms(target);
    if (forms === null || forms.length > 1) return true;
    return namesSecretFile(target);
}

const WRITE_ADVICE = 'Read the output on stdout, or pipe it (2>&1, >&2 and >/dev/null are not refused).';
const READ_ADVICE = 'Redirect from a file inside the checkout, spelled out in full (</dev/null is not refused).';

/**
 * The redirections written on a git command itself. `git diff HEAD >.env`
 * (and `>.env git diff HEAD`, `coproc git diff HEAD >.env`) has the shell
 * open the file for writing before git starts, so it is truncated whatever
 * git prints. An input redirection from a file outside the checkout, a word
 * bash rewrites, a descriptor opened elsewhere on the line, or a file holding
 * secrets reaches git on stdin, and `git log --stdin <~/.git-credentials`
 * prints each line it cannot read as a revision.
 */
function gitRedirectRefusal(outs, stdinFrom) {
    const written = (outs ?? []).find(writesPath);
    if (written !== undefined) {
        return block(
            `Blocked: \`>${written}\` on git: the shell opens that file for writing before git starts, so it is ` +
                `truncated whatever git then prints (\`git diff HEAD >.env\` empties .env). ${WRITE_ADVICE}`
        );
    }
    if (stdinFrom !== undefined && (unsafeInputTarget(stdinFrom) || DUP_FD.test(stdinFrom))) {
        return block(
            `Blocked: git reading its input from \`<${stdinFrom}\`, a file outside the checkout, a word bash rewrites ` +
                'first, a descriptor opened on a file this hook cannot see, or a file that can hold secrets; ' +
                "git log --stdin prints each line it cannot read as a revision, so the file's lines reach the output. " +
                READ_ADVICE
        );
    }
    return null;
}

/** The module a python command line runs with -m (`-m pytest`, `-mpytest`, `-Bm pytest`), or null. */
function pythonModule(args) {
    for (let i = 0; i < args.length; i++) {
        const a = args[i];
        if (!a.startsWith('-') || a === '-' || a === '--') return null;
        const cluster = /^-[BEIOPRSbdqsuvx]*m([\s\S]*)$/.exec(a);
        if (cluster) return cluster[1] === '' ? (args[i + 1] ?? null) : cluster[1];
    }
    return null;
}

/**
 * Record an exported variable the guard watches, as `export NAME=value` does;
 * a null value means exported with a value this hook cannot read.
 */
function recordExported(state, name, value) {
    const base = name.endsWith('+') ? name.slice(0, -1) : name;
    if (/^(GIT_CONFIG_|GIT_SSH)/i.test(base) || WATCHED_ENV.test(base) || PYTHON_ENV.test(base) || LOADER_ENV.test(base) || RUFF_WRITE_ENV.test(base) || SHELLOPTS_ENV.test(base)) {
        const exported = (state.exportedEnv ??= {});
        // A risky value stays: the line is read again after its last assignment,
        // and `GIT_PAGER=x f; GIT_PAGER=cat f` ran x in the first call.
        if (Object.hasOwn(exported, name) && riskyVariable({ [name]: exported[name] }) !== undefined) return;
        exported[name] = value;
    }
}

/**
 * A GH_REPO in `env` (names to values, null for one this hook cannot read) that
 * does not name this repository reaches commands read apart from it: the body of
 * a function it is set in front of, the line around an eval text that sets it
 * (#326), or a function or trap action written before the change (#328). The
 * repository an `export GH_REPO=` gave is then unknown for the rest of the line,
 * and naming this one again restores nothing. The flag is on the object the child
 * states share, so it holds outside the text that set it.
 */
function forgetGhRepo(state, env) {
    for (const [key, value] of Object.entries(env)) {
        if (key === 'GH_REPO+' || (key === 'GH_REPO' && !isTarget(value ?? ''))) state.functionCalls.ghRepoUnknown = true;
    }
}

/**
 * Whether a GH_REPO set here reaches commands read apart from it: this is the
 * text of an eval or the like, or the line defines a function or sets a trap,
 * whose body or action runs later than where it is written (#328).
 */
function ghRepoReachesOtherText(state) {
    return Boolean(state.nestedText || state.functionCalls.trapSet || state.functions.size);
}

/**
 * A shell assignment to a name that is already exported changes what later
 * commands read: `export GIT_PAGER=cat; GIT_PAGER=./x`. A null value is one
 * this hook cannot read. `key` may end in `+`, for `+=`.
 */
function reassignExported(state, key, value) {
    const name = key.endsWith('+') ? key.slice(0, -1) : key;
    if (name === 'GH_REPO') {
        if (ghRepoReachesOtherText(state)) forgetGhRepo(state, { [key]: value });
        // Appended to, or set by a builtin: no known repository. Naming this
        // repository restores nothing: the assignment may be in a function
        // that is never called, or local to one.
        const repo = key === name ? value : null;
        if (state.ghRepoExported && !(repo !== null && isTarget(repo))) state.exportedGhRepo = repo;
        return;
    }
    const exported = state.exportedEnv ?? {};
    if (Object.hasOwn(exported, name) || Object.hasOwn(exported, `${name}+`)) recordExported(state, key, value);
}

/**
 * Whether `set ARGS` turns allexport on (true), off (false) or leaves it as it
 * is (null), read as bash's getopt reads it: `-a` or `-o allexport` turn it on,
 * `+a` or `+o allexport` off, a letter may stand in a cluster (`-ea`), and the
 * last one wins. `-o NAME` takes the next word, so `set -o errexit -a` is read
 * as two options. Options end at `--` or a word that is not one. A word bash
 * expands before set reads it (`set -$o`, `set $opts`, `set -o $name`, a
 * glob or a brace) can turn it on: read as on.
 */
function setsAllexport(args) {
    let on = null;
    for (let i = 0; i < args.length; i++) {
        if (EXPANDED_WORD.test(args[i])) return true;
        const m = /^([-+])([a-zA-Z]+)$/.exec(args[i]);
        if (!m) break;
        if (m[2].includes('a')) on = m[1] === '-';
        if (m[2].includes('o')) {
            const next = args[i + 1];
            if (next === undefined || /^[-+]/.test(next)) continue;
            if (EXPANDED_WORD.test(next)) return true;
            if (next === 'allexport') on = m[1] === '-';
            i++;
        }
    }
    return on;
}

// A word bash rewrites before a builtin reads it: a parameter or command
// substitution, a glob a planted file name can match, or a brace expansion.
const EXPANDED_WORD = /[$`*?[{]/;

/**
 * Whether `shopt ARGS` can turn allexport on: `-s` with `-o` (`shopt -so
 * allexport`, `shopt -s -o allexport`) names a `set -o` option. Any word bash
 * expands first (`shopt -so $name`) is read as turning it on. `shopt -uo
 * allexport` is not read as turning it off, which only refuses more.
 */
function shoptSetsAllexport(args) {
    if (args.some((a) => EXPANDED_WORD.test(a))) return true;
    let flags = '';
    let i = 0;
    for (; i < args.length && /^-[a-zA-Z]+$/.test(args[i]); i++) flags += args[i].slice(1);
    if (args[i] === '--') i++;
    return flags.includes('s') && flags.includes('o') && args.slice(i).includes('allexport');
}

// The set options a shell turns on as it starts.
const SHELLOPTS_ENV = /^SHELLOPTS\+?$/;

/**
 * Indexes of the words in a shell's arguments that are values of -o, +o, -O or
 * +O (`bash -o allexport`, `-co allexport`). Each such letter in a cluster
 * takes one of the following words, in order. The word after --rcfile or
 * --init-file is its value too.
 */
function shellOptionValues(args) {
    const values = new Set();
    for (let i = 0; i < args.length; i++) {
        if (!values.has(i) && (args[i] === '--rcfile' || args[i] === '--init-file')) values.add(i + 1);
        if (values.has(i) || !/^[-+][a-zA-Z]+$/.test(args[i])) continue;
        let next = i + 1;
        for (const letter of args[i].slice(1)) if (letter === 'o' || letter === 'O') values.add(next++);
    }
    return values;
}

/**
 * Whether the option words a shell is started with (`bash -a`, `-ac`,
 * `-o allexport`) turn allexport on in it. A word bash expands first is read
 * as turning it on, and a later `+a` is not read as turning it off, which
 * only refuses more.
 */
function shellSetsAllexport(options) {
    return options.some((a) => /^-[a-zA-Z]*a/.test(a) || a === 'allexport' || EXPANDED_WORD.test(a));
}

/**
 * Whether a segment running `cmd ARGS` sets a variable by a builtin this hook
 * does not follow under `set -a`: read, mapfile / readarray, `printf -v`,
 * the loop variable of for / select, getopts, let and `wait -p`.
 */
function setsVariable(cmd, args) {
    if (cmd === 'printf') return args.some((a) => a.startsWith('-v'));
    if (cmd === 'wait') return waitNames(args).length > 0;
    return ['read', 'mapfile', 'readarray', 'for', 'select', 'getopts', 'let'].includes(cmd);
}

function blockAllexportSetter(what) {
    return block(
        `Blocked: \`${what}\` after \`set -a\` (allexport) exports the variable it sets, and this hook does not ` +
            'follow which one, so a later git could read a program or file from it. Turn allexport off first ' +
            '(`set +a`), or set the variable with a plain NAME=value assignment.'
    );
}

/**
 * The name of the pre-approved checker or test command a segment runs, or
 * null: shellcheck, ruff, pytest and coverage (also through `python -m`), a
 * shell under -n (`bash -n`), `node --test`, the policy checker and the
 * container test harness. Their allow rules let them run with no prompt, so
 * a write redirection on one would write a file under that approval.
 */
function approvedRunner(cmd, args) {
    if (cmd === 'shellcheck' || cmd === 'ruff' || cmd === 'coverage' || cmd === 'run.sh' || isPytest(cmd)) return cmd;
    if (SHELLS.has(cmd) && args.some((a) => /^-[a-zA-Z]*n[a-zA-Z]*$/.test(a))) return `${cmd} -n`;
    if (isPython(cmd)) {
        const module = pythonModule(args);
        return module === 'pytest' || module === '_pytest' || module === 'coverage' ? `${cmd} -m ${module}` : null;
    }
    if (cmd === 'node' || cmd === 'nodejs') {
        if (args.some((a) => a === '--test' || a.startsWith('--test-') || a.startsWith('--test='))) return `${cmd} --test`;
        if (args.some((a) => basename(a) === 'check-policies.mjs')) return `${cmd} ${args.find((a) => basename(a) === 'check-policies.mjs')}`;
    }
    return null;
}

/**
 * A write redirection on a pre-approved checker or test command
 * (`shellcheck --version >.claude/hooks/guard-bash.mjs`, `python3 -m pytest
 * --version >notes.txt`, also through `<>`, which opens the file read-write).
 * The shell opens the file before the command starts, so the allow rule that
 * approves a read-only check would let it truncate or overwrite any file,
 * the hook script included. As on git, any written path is refused.
 */
function approvedRunnerRedirectRefusal(runner, outs) {
    const written = (outs ?? []).find(writesPath);
    if (written === undefined) return null;
    return block(
        `Blocked: \`>${written}\` (or \`<>${written}\`) on \`${runner}\`: the shell opens that file for writing before ` +
            `${runner} starts, so a pre-approved check would overwrite it (\`shellcheck --version >.claude/hooks/guard-bash.mjs\` ` +
            `replaces the hook). ${WRITE_ADVICE}`
    );
}

/**
 * The words of the command a segment runs: leading NAME=value words, shell
 * keywords, `function NAME` and `coproc` (with its NAME before a group) are
 * stepped over, and so are the wrappers with their own options, down to the
 * command they run. Empty when the segment runs no command.
 */
function commandWords(words) {
    let w = words.slice();
    for (;;) {
        spend();
        while (w.length && (isAssignment(w[0]) || KEYWORDS.has(w[0]) || w[0] === 'function' || w[0] === 'coproc')) {
            if (w[0] === 'function' || (w[0] === 'coproc' && w[2] === '{')) w.shift();
            w.shift();
        }
        if (!w.length || !WRAPPERS.has(basename(w[0]))) return w;
        const cmd = basename(w[0]);
        w = expandWrapperOptions(cmd, w);
        const idx = wrappedIndex(cmd, w);
        if (idx === -1) return [];
        w = w.slice(idx);
    }
}

/**
 * The index in `w`, whose first word is the wrapper `cmd`, of the command it runs, or -1.
 * wrapperTarget() reads a -v anywhere in `command ...` as the lookup form, so
 * `command -p printf -v HOME 1` looks like a lookup. Only command's own leading
 * options decide; its target is the first word after them.
 */
function wrappedIndex(cmd, w) {
    const idx = wrapperTarget(w);
    if (cmd !== 'command' || idx !== -1) return idx;
    let k = 1;
    while (k < w.length && /^-[a-zA-Z]+$/.test(w[k]) && !/[vV]/.test(w[k])) k++;
    if (w[k] === '--') k++;
    else if (/^-[a-zA-Z]+$/.test(w[k] ?? '')) return -1; // `command -v NAME` is a lookup
    return k < w.length ? k : -1;
}

// How deep holdsGit() follows eval inside eval text; deeper text counts as running git.
const EVAL_DEPTH_LIMIT = 8;

/**
 * Whether a segment runs git, read through reserved words, assignments and
 * wrappers (commandWords()): itself, through a call of one of the shell
 * functions in `calls`, or through an eval whose text does, since eval runs
 * its text in this shell with the segment's redirections in place. With
 * `runners` set, a pre-approved checker or test command (approvedRunner())
 * counts as git does: a write redirection reaches it through a group in the
 * same way.
 */
function runsGitOrCall(words, calls, depth = 0, runners = false) {
    const rest = commandWords(words);
    if (!rest.length) return false;
    if (basename(rest[0]) === 'git' || (calls?.size > 0 && calls.has(rest[0]))) return true;
    if (runners && approvedRunner(basename(rest[0]), rest.slice(1)) !== null) return true;
    if (rest[0] !== 'eval') return false;
    return depth >= EVAL_DEPTH_LIMIT || holdsGit(evalText(rest.slice(1)), calls, depth + 1, runners);
}

/** The text eval runs from its arguments: a leading `--` ends eval's options and is not part of it. */
function evalText(args) {
    return (args[0] === '--' ? args.slice(1) : args).join(' ');
}

/**
 * Whether a command text runs git (or, with `runners` set, a pre-approved
 * checker or test command) in any of its segments, substitutions or eval texts.
 */
function holdsGit(text, calls, depth = 0, runners = false) {
    spend();
    return (
        tokenize(text).some((words) => runsGitOrCall(words, calls, depth, runners)) ||
        extractSubstitutions(text).some((t) => holdsGit(t, calls, depth, runners))
    );
}

/**
 * The redirections written on an eval whose text runs git or a pre-approved
 * checker or test command, or calls a shell function that does. bash opens them before eval reads its text, and every
 * command the text runs inherits them, as for a group: `eval git diff HEAD
 * >.env` truncates the file, `eval 'git log --stdin' <.env` prints its first
 * line, and `f() { git diff HEAD; }; eval f >.env` does the same through f.
 */
function evalRedirectRefusal(outs, stdinFrom, what = 'an eval') {
    const written = (outs ?? []).find(writesPath);
    if (written !== undefined) {
        return block(
            `Blocked: \`>${written}\` is written on ${what} whose text runs git or a pre-approved check, and bash opens it for writing ` +
                `before the text runs, so the file is truncated before the command starts (\`eval git diff HEAD >.env\`). ${WRITE_ADVICE}`
        );
    }
    if (stdinFrom !== undefined && (unsafeInputTarget(stdinFrom) || DUP_FD.test(stdinFrom))) {
        return block(
            `Blocked: \`<${stdinFrom}\` is written on ${what} whose text runs git or a pre-approved check, and every command the text runs ` +
                "reads that input, so git log --stdin prints its lines (`eval 'git log --stdin' <.env`). " +
                READ_ADVICE
        );
    }
    return null;
}

/**
 * A source/`.` operand naming stdin or another open descriptor in its
 * ordinary spelling: /dev/stdin, /dev/fd/N, /proc/self/fd/N (#291). Other
 * spellings of the same file (`/dev/./stdin`, `//dev/stdin`,
 * `/proc/self/root/dev/stdin`, `<(...)`, a name built from a variable or
 * braces) take deliberate obfuscation and stay out of scope, as the header says.
 */
const STDIN_OPERAND = /^\/(?:dev\/(?:stdin|fd\/\d+)|proc\/self\/fd\/\d+)$/;

/** A here-string or heredoc written on a descriptor other than 0: `3<<<x`, `4<<EOF`, `{v}<<<x`. */
const OTHER_FD_HERE = /[\d}]<</;

/** The fd 0 spellings of STDIN_OPERAND: the only ones a here-string, heredoc or pipe feeds. */
const STDIN_FD0 = /^\/(?:dev\/(?:stdin|fd\/0+)|proc\/self\/fd\/0+)$/;

/**
 * The text a source of stdin runs, or undefined when this hook cannot read
 * it: the segment's own here-string or heredoc, else the text piped in by a
 * `cat` of a heredoc or here-string or by a plain `echo` (no options but -n).
 * A `<file`, another descriptor, any other producer (printf and `echo -e`
 * rewrite escapes), no input, or text holding `$` or a backtick (expanded
 * before it runs) is unreadable.
 */
function sourcedStdinText(file, words, line = '') {
    if (!STDIN_FD0.test(file) || words.stdinFrom !== undefined) return undefined;
    // The reader keeps a segment's here-string or heredoc whatever descriptor it
    // is written on, and only the last of several here-strings. `3<<<x`,
    // `{v}<<<x` and a second `<<<` can hide the text fd 0 really reads, so a
    // line with such a redirection is unreadable, as is one with a numbered or
    // named descriptor before `<<` (a quoted `<<` refuses too: fail closed).
    if (OTHER_FD_HERE.test(line) || (line.match(/<<</g) ?? []).length > 1 || (line.match(/(?<!<)<<(?!<)/g) ?? []).length > 1) return undefined;
    let text;
    const own = [words.heredocBody, words.hereString].filter((t) => t !== undefined);
    if (own.length) text = own.join('\n');
    else if (words.pipedFrom && !words.pipedFrom.pipedFrom) text = pipedLiteral(words.pipedFrom);
    return text !== undefined && !/[$`]/.test(text) ? text : undefined;
}

/** The text `cat <<EOF`, `cat <<<'...'` or a plain `echo` writes, or undefined for any other producer. */
function pipedLiteral(f) {
    const name = f[0];
    if (name === 'cat' && f.length === 1 && f.stdinFrom === undefined) {
        const texts = [f.heredocBody, f.hereString].filter((t) => t !== undefined);
        return texts.length ? texts.join('\n') : undefined;
    }
    if (name !== 'echo') return undefined;
    const rest = f.slice(1);
    while (rest[0] === '-n') rest.shift();
    return rest.some((a) => a.startsWith('-')) ? undefined : rest.join(' ');
}

function blockUnreadableSourcedStdin(shown) {
    return block(
        `Blocked: \`${shown}\` runs, in this shell, text read from stdin or an open descriptor that this hook ` +
            'cannot read, so none of its rules see the commands in it. Write the commands on the line itself, or ' +
            "source a here-string with no `$` or backtick (`source /dev/stdin <<<'cmd'`) so its text is checked as eval text is."
    );
}

/**
 * The redirections written after the end of a group that holds git or a
 * pre-approved checker or test command (approvedRunner()), read
 * from `seg`, the segment the shared reader leaves for them. bash applies a
 * redirection written after `}`, the `)` of a subshell, `fi`, `done` or
 * `esac` to every command inside the group, so `{ git diff HEAD; } >.env`
 * truncates the file and `( git log --stdin ) <.env` prints its first line,
 * exactly as the plain forms do. The same write after a group that holds
 * `shellcheck --version` truncates the file under the allow rule for a
 * read-only check, as the plain form does (`{ shellcheck --version; }
 * >.claude/hooks/guard-bash.mjs`).
 */
function groupRunRefusal(seg, closer) {
    const written = (seg.outs ?? []).find(writesPath);
    if (written !== undefined) {
        return block(
            `Blocked: \`>${written}\` is written after the \`${closer}\` that ends a group holding git or a pre-approved check, and bash ` +
                'applies a redirection written there to every command inside the group, so the file is opened for ' +
                `writing and truncated before git runs (\`{ git diff HEAD; } >.env\`). ${WRITE_ADVICE}`
        );
    }
    const target = seg.stdinFrom;
    if (target !== undefined && (unsafeInputTarget(target) || DUP_FD.test(target))) {
        return block(
            `Blocked: \`<${target}\` is written after the \`${closer}\` that ends a group holding git or a pre-approved check, and bash hands ` +
                'that input to every command inside the group, so git log --stdin prints its lines as it would with ' +
                `the redirection written on git itself (\`( git log --stdin ) <.env\`). ${READ_ADVICE}`
        );
    }
    return null;
}

// The reserved words that open a compound command bash can redirect as a
// whole, the words that close each, and the words after which the next word
// still stands where a command name does.
const GROUP_OPENERS = new Set(['{', 'if', 'for', 'while', 'until', 'select', 'case']);
const GROUP_CLOSERS = { '}': ['{'], fi: ['if'], done: ['for', 'while', 'until', 'select'], esac: ['case'] };
const LOOP_OPENERS = new Set(GROUP_CLOSERS.done);
const GROUP_LEADING_WORDS = new Set(['!', 'then', 'else', 'elif', 'do']);
const COPROC_NAME = /^[A-Za-z_][A-Za-z0-9_]*$/;

/**
 * groupRunRefusal() for the groups opened and closed by reserved words
 * (`{ }`, `if ... fi`, `for`/`while`/`until`/`select ... done`,
 * `case ... esac`), also behind `coproc` and `coproc NAME`. The shared
 * reader splits the line into segments at every operator, so the groups are
 * followed segment by segment: an opener at the start of a segment opens
 * one, a git command (or a substitution, when one in the line runs git)
 * marks every open group, and a closer reads its segment's redirections
 * against the group it ends.
 */
function keywordGroupRefusal(segments, substitutionsRunGit, calls) {
    const stack = [];
    for (const seg of segments) {
        spend();
        let i = 0;
        let closed = null;
        let closer = '';
        for (; i < seg.length; i++) {
            const word = seg[i];
            if (GROUP_LEADING_WORDS.has(word) || isAssignment(word)) continue;
            if (word === 'coproc') {
                // `coproc NAME { ...; }`: the name is not the command.
                if (COPROC_NAME.test(seg[i + 1] ?? '') && GROUP_OPENERS.has(seg[i + 2])) i++;
                continue;
            }
            if (word === 'function') {
                i++;
                continue;
            }
            if (word === 'time') {
                // `time -p { ...; }` times the group; before a plain command, commandWords() reads it as a wrapper.
                let j = i + 1;
                while (seg[j] === '-p' || seg[j] === '--') j++;
                if (!GROUP_OPENERS.has(seg[j])) break;
                i = j - 1;
                continue;
            }
            if (GROUP_OPENERS.has(word)) {
                stack.push({ kind: word, git: false });
                // The words after `for`, `select` and `case` are a name, values or a subject, not a command.
                if (word === 'for' || word === 'select' || word === 'case') i = seg.length;
                continue;
            }
            if (Object.hasOwn(GROUP_CLOSERS, word)) {
                const at = stack.findLastIndex((g) => GROUP_CLOSERS[word].includes(g.kind));
                if (at !== -1) {
                    closed = stack[at];
                    stack.length = at;
                    closer = word;
                }
                i++;
            }
            break;
        }
        const rest = seg.slice(i);
        // A substitution anywhere in the segment runs inside the group too (`{ x=$(git log --stdin); } <.env`).
        const substitution = seg.some((w) => /\$\(|`|\/dev\/fd\/N/.test(w));
        // An eval of git, or of a call of such a function, runs it inside the group too (`{ eval git diff HEAD; } >.env`).
        if (stack.length && ((rest.length > 0 && runsGitOrCall(rest, calls, 0, true)) || (substitution && substitutionsRunGit()))) {
            for (const group of stack) group.git = true;
        }
        if (closed?.git) {
            const r = groupRunRefusal(seg, closer);
            if (r) return r;
        }
    }
    return null;
}

/**
 * groupRunRefusal() for subshells, `( ... )`, which the shared reader drops
 * from its segments: each `(` that opens no substitution is matched with
 * closeParen(), and when the text inside holds git, the redirections written
 * after its `)` are read. Subshells inside are read the same way.
 */
function subshellGroupRefusal(text, calls) {
    let found = null;
    walkExpanded(text, (t, i, inDouble) => {
        if (found) return t.length;
        const c = t[i];
        // Substitution bodies are checked on their own by checkCommand().
        if (c === '`') {
            const end = t.indexOf('`', i + 1);
            return end === -1 ? t.length : end + 1;
        }
        if ((c === '$' || (!inDouble && (c === '<' || c === '>'))) && t[i + 1] === '(') return closeParen(t, i + 2);
        if (inDouble || c !== '(') return undefined;
        const end = closeParen(t, i + 1);
        const body = t.slice(i + 1, Math.max(i + 1, end - 1));
        if (holdsGit(body, calls, 0, true)) {
            const run = tokenize(`: ${t.slice(end)}`)[0];
            if (run) found = groupRunRefusal(run, ')');
        }
        found ??= subshellGroupRefusal(body, calls);
        return end;
    });
    return found;
}

/**
 * An `exec` with an input redirection that could hand a later command a file
 * it must not print. `exec <.env` (or `exec 0<.env`, `exec 3<.env`) opens the
 * file for the shell itself, so every later command inherits it:
 * `exec <.env; git log --stdin` prints its first line as `git log --stdin
 * <.env` does, and so does a `bash -c 'git log --stdin'` started after it. An
 * exec read from the text of an eval or a trap action runs in this shell
 * too; checkSegment() reads those texts with checkCommand(). Where the exec
 * stands, and whether a command follows it at all, is not weighed: that can
 * only refuse more.
 */
function execInputRefusal(seg) {
    if (!seg.some((w) => basename(w) === 'exec')) return null;
    const opened = seg.stdinFrom !== undefined && unsafeInputTarget(seg.stdinFrom) ? seg.stdinFrom : undefined;
    const here = seg.hereString !== undefined && /[$`]/.test(seg.hereString) ? `<<<${seg.hereString}` : undefined;
    if (opened === undefined && here === undefined) return null;
    return block(
        `Blocked: \`exec ${here ?? `<${opened}`}\` opens that input for the shell itself, so every later command ` +
            'inherits it: `exec <.env; git log --stdin` prints the first line of the file exactly as ' +
            '`git log --stdin <.env` does, and so does a child shell started after it. Redirect the command itself. ' +
            READ_ADVICE
    );
}

/**
 * Every input-redirection target written in each piece of a command line,
 * pieces being cut at the unquoted `; & | ( )` and newlines. The shared
 * reader keeps only the LAST `<` target of a segment and drops its
 * descriptor number, so `git log --stdin <.env 3<revs.txt` reaches the
 * rules above as a read from revs.txt. Here quotes and backslashes are
 * stepped over, `<<` and `<<<` (heredocs, here-strings) are not input files,
 * and a `<(...)` process substitution counts as the unsafe target it is.
 * Only what ends a command cuts a piece: a `$(...)` or backtick substitution
 * (whose body checkCommand() reads on its own) and the `|` of a `>|` write
 * are stepped over, so an ordinary operand or redirection between two inputs
 * cannot hide one of them. A brace never cuts: bash reads `{` and `}` as
 * group words only where a command starts, after a `;`, `&`, `|`, `(`,
 * newline or another such brace, which already cut, and anywhere else
 * (`HEAD@{1}`, `git log --stdin <.env -- } 3<revs.txt`) a brace is an
 * ordinary operand.
 */
function inputTargetsByPiece(text) {
    const pieces = [[]];
    let quote = '';
    for (let i = 0; i < text.length; i++) {
        spend();
        const ch = text[i];
        if (quote) {
            if (ch === quote) quote = '';
            else if (ch === '\\' && quote === '"') i++;
            continue;
        }
        if (ch === '\\') i++;
        else if (ch === "'" || ch === '"') quote = ch;
        else if (ch === '$' && text[i + 1] === '(') i = closeParen(text, i + 2) - 1;
        else if (ch === '`') {
            const end = text.indexOf('`', i + 1);
            i = end === -1 ? text.length : end;
        } else if (ch === '>' && text[i + 1] === '|') i++;
        else if (/[;&|()\n]/.test(ch) && !(ch === '&' && (text[i - 1] === '<' || text[i - 1] === '>' || text[i + 1] === '>'))) pieces.push([]);
        else if (ch === '<' && text[i + 1] === '<') {
            while (text[i + 1] === '<') i++;
        } else if (ch === '<') {
            let j = i + 1;
            if (text[j] === '(') {
                pieces.at(-1).push('/dev/fd/N');
                continue;
            }
            if (text[j] === '&' || text[j] === '>') j++;
            while (text[j] === ' ' || text[j] === '\t') j++;
            let target = '';
            let q = '';
            for (; j < text.length; j++) {
                const c = text[j];
                if (q) {
                    if (c === q) q = '';
                    else target += c;
                } else if (c === "'" || c === '"') q = c;
                else if (c === '\\' && j + 1 < text.length) target += text[++j];
                else if (/[\s;&|()<>]/.test(c)) break;
                else target += c;
            }
            pieces.at(-1).push(target);
        }
    }
    return pieces;
}

/**
 * A piece with more than one input redirection, one of them unsafe, on a
 * line that runs git or an exec. bash applies them all in order, so
 * `git log --stdin <.env 3<&-` still feeds .env to git on stdin, and
 * `{ git log --stdin; } <.env 3<revs.txt` and `exec <.env 3</dev/null; git
 * log --stdin` do the same through a group and an exec; the single-target
 * rules see only the last redirection. Fails closed on any such target.
 */
function multipleInputRefusal(command) {
    if (!(/\bexec\b/.test(command) || holdsGit(command))) return null;
    for (const piece of inputTargetsByPiece(command)) {
        if (piece.length < 2) continue;
        const bad = piece.find((t) => unsafeInputTarget(t) || DUP_FD.test(t));
        if (bad !== undefined) {
            return block(
                `Blocked: \`<${bad}\` is one of several input redirections on a command that can reach git or an ` +
                    'exec, and this hook reads only the last of them; bash applies every one, so the file can still ' +
                    'be git\'s stdin (`git log --stdin <.env 3<revs.txt`). Write one input redirection per command. ' +
                    READ_ADVICE
            );
        }
    }
    return null;
}

// A shell function definition: `NAME()`, `NAME ( )` or `function NAME`. The name
// is found by a linear scan: one regex with an unanchored name before `(`
// backtracks quadratically on a long word (#249).
const FUNCTION_NAME_CHAR = /[^\s;&|(){}<>'"`$=\\]/;
const FUNCTION_KEYWORD = /\bfunction\s+([^\s;&|(){}<>'"`$=\\]+)/g;
const EMPTY_PARENS = /\(\s*\)/g;

function functionNames(command) {
    const names = new Set();
    for (const m of command.matchAll(FUNCTION_KEYWORD)) names.add(m[1]);
    for (const m of command.matchAll(EMPTY_PARENS)) {
        let end = m.index;
        while (end > 0 && /\s/.test(command[end - 1])) end--;
        let start = end;
        while (start > 0 && FUNCTION_NAME_CHAR.test(command[start - 1])) start--;
        if (start < end) names.add(command.slice(start, end));
    }
    return names;
}

/**
 * A redirection written on a call to a shell function defined on a line
 * that runs git. bash applies it to every command in the function's body, so
 * `f() { git log --stdin; }; f <.env` prints the file's first line as
 * `git log --stdin <.env` does, and `f >.env` truncates the file. Which
 * function holds git is not weighed: any function called with such a
 * redirection on that line is refused, which can only refuse more.
 */
function functionCallRefusal(command, segments, names) {
    if (names.size === 0) return null;
    for (const seg of segments) {
        const name = commandWords(seg)[0];
        if (!names.has(name)) continue;
        const written = (seg.outs ?? []).find(writesPath);
        const target = seg.stdinFrom;
        const read = target !== undefined && (unsafeInputTarget(target) || DUP_FD.test(target));
        if (written !== undefined || read) {
            return block(
                `Blocked: \`${written !== undefined ? `>${written}` : `<${target}`}\` is written on a call to ` +
                    `\`${name}\`, a shell function defined on a line that runs git or a pre-approved check, and bash applies it to every ` +
                    'command in the function, so `f() { git log --stdin; }; f <.env` prints the file as ' +
                    '`git log --stdin <.env` does and `f >.env` truncates it. ' +
                    `${written !== undefined ? WRITE_ADVICE : READ_ADVICE}`
            );
        }
    }
    return null;
}

/** The action a `trap` builtin runs: the first word after its options, or undefined. */
function trapAction(args) {
    let k = 0;
    while (k < args.length && args[k].startsWith('-') && args[k] !== '-') {
        k++;
        if (args[k - 1] === '--') break;
    }
    return args[k];
}

/**
 * True if a segment may change the working directory in a way checkSegment()
 * does not follow: the shared changesDirectory() reads it as a cd, pushd or
 * popd, but its command word is not one of them spelled out (`eval cd DIR`,
 * `{cd,} DIR`, `c? DIR`, `$X DIR`). A plain `cd DIR` is followed by cdTarget().
 */
function untrackedDirectoryChange(words) {
    if (!changesDirectory(words)) return false;
    const k = words.findIndex((x) => !(isAssignment(x) || KEYWORDS.has(x) || WRAPPERS.has(basename(x)) || x.startsWith('-')));
    return k === -1 || !CHDIR.has(words[k]);
}

// `$'...'` strings whose end is easy to misplace: one holding an escaped quote
// (`$(printf $'\'') ...`), or `\c` before a quote or backslash (`$'\c\\'`).
// Read in the wrong place, a command bash runs after the string is taken for
// data. The shared reader now ends them where bash does when it reads words,
// substitutions and `$(...)` bodies (readAnsiC(), closeParen(), akmods
// 9d62f85), and a heredoc delimiter since akmods d790ec8 (`<<$'\''`,
// readHeredocStart()), but the body of an extended glob group
// (extglobAsStar()) still reads `$'` as a plain `'`. So a command line holding
// such a string is still refused. The body is matched the way bash's lexer
// reads it: a backslash and the character after it are one unit.
const MISREAD_ANSI_C = /\$'(?:[^'\\]|\\[^'c]|\\c[^'\\])*(?:\\'|\\c['\\])/;

// Every value given to an integer variable (`declare -i n`) is arithmetic, so
// `declare -i n=HOME=1` and `declare -i n; n=HOME=5` assign HOME. The names are
// collected from the whole line first and every `name=value` word for one is
// read, wherever it stands, so the order the line runs in does not matter. A
// value given by read, mapfile, readarray, printf -v, for or select is refused
// in checkSegment() (#251, #253).
function integerNames(segments) {
    const names = new Set();
    for (const words of segments) {
        const at = words.findIndex((x) => x === 'declare' || x === 'typeset' || x === 'local');
        if (at === -1) continue;
        const args = words.slice(at + 1);
        if (!args.some((a) => /^-[a-zA-Z]*i/.test(a))) continue;
        for (const a of args) if (!a.startsWith('-')) names.add(assignedName(a) ?? a);
    }
    return names;
}

// The names this line makes namerefs, collected from the whole line first, as
// integerNames() does, so the order the line runs in does not matter. A for or
// select over one is refused in checkSegment() (#345).
function namerefNames(segments) {
    const names = [];
    for (const words of segments) {
        const at = words.findIndex((x) => NAMEREF_SETTERS.has(x));
        if (at === -1) continue;
        const args = words.slice(at + 1);
        if (!args.some((a) => NAMEREF_OPTION.test(a))) continue;
        for (const a of args) if (!a.startsWith('-')) names.push(a.split('=')[0].replace(/\+$/, ''));
    }
    return names;
}

function blockIntegerValue(what) {
    return block(
        `Blocked: \`${what}\` gives an integer variable (\`declare -i\`) a value this hook cannot read, and bash ` +
            'evaluates it as arithmetic, which can assign any variable. Use a variable without -i, or another name.'
    );
}

// `[[ x=HOME=1 -eq 1 ]]`: both sides of a `[[ ]]` number comparison are arithmetic.
// The reader ends a segment at `&&`, `||` and parens, so the words next to the
// operator are read on any line that holds `[[`.
const NUMBER_TEST = /^-(?:eq|ne|lt|le|gt|ge)$/;

// A descriptor variable (`exec {HOME}>/dev/null`, `: {PATH}<<<x`) is assigned the
// number of the descriptor bash opens, and its subscript is arithmetic.
const DESCRIPTOR_VARIABLE = /^\{([A-Za-z_][A-Za-z0-9_]*)(?:\[([\s\S]*)\])?\}$/;

// An indexed array's subscript is arithmetic: `a[HOME=1]=x`, `a+=([HOME=1]=x)`
// and `test -v 'a[HOME=1]'` / `[[ -v a[HOME=1] ]]` assign HOME (#253). The words
// of `a=( ... )` stand on their own, so `[i]=value` is read with no name.
const SUBSCRIPTED = /^(?:[A-Za-z_][A-Za-z0-9_]*)?\[/;

/** The subscript of `name[i]...` or `[i]...` and the text after its `]`, or null. */
function subscriptOf(word) {
    const m = SUBSCRIPTED.exec(word);
    if (!m) return null;
    const close = closeDelimiter(word, m[0].length, '[', ']');
    return { name: m[0].length > 1, expr: word.slice(m[0].length, close), rest: word.slice(close + 1) };
}

/** The refusal for an integer-variable value, subscript, number test or descriptor variable that git would see, or null. */
function checkAssignedArithmetic(command, segments, integers) {
    const tests = command.includes('[[');
    for (const words of segments) {
        for (let k = 0; k < words.length; k++) {
            const word = words[k];
            const name = assignedName(word);
            if (name !== null && integers.has(name)) {
                const value = word.slice(word.indexOf('=') + 1);
                // a value with an expansion, or an empty one that may open a `(...)` list, cannot be read here
                if (value === '' || /[$`]/.test(value)) return blockIntegerValue(word);
                const r = checkArithmetic(value, word);
                if (r) return r;
            }
            if (tests && NUMBER_TEST.test(word)) {
                for (const side of [words[k - 1], words[k + 1]]) {
                    const r = side === undefined ? null : checkArithmetic(side, `[[ ${side} ${word} ]]`);
                    if (r) return r;
                }
            }
            const sub = subscriptOf(word);
            if (sub && (/^\+?=/.test(sub.rest) || (sub.name && words[k - 1] === '-v'))) {
                const r = checkArithmetic(sub.expr, word);
                if (r) return r;
            }
            const fd = DESCRIPTOR_VARIABLE.exec(word);
            if (fd) {
                const r = checkArithmetic(fd[1], word) ?? (fd[2] === undefined ? null : checkArithmetic(fd[2], word));
                if (r) return r;
            }
        }
    }
    return null;
}

// Two assignments the words above do not show, so they are found on the command
// line itself. Bash reads a subscript with spaces (`a[HOME = 1]=x`,
// `a=([HOME = 1]=x)`) as one, while the reader splits it at them. And
// `${n:=value}` or `${n=value}` gives an integer variable its value (#251).
const BEFORE_SUBSCRIPT = /[A-Za-z0-9_ \t\n;&|(]/;

/** The refusal for a subscript assignment or an integer variable's default value on the line, or null. */
function checkWrittenAssignments(command, integers) {
    let refusal = null;
    walkExpanded(command, (text, i, inDouble) => {
        // a `$(...)` body is checked as a command of its own
        if (text[i] === '$' && text[i + 1] === '(' && text[i + 2] !== '(') return closeParen(text, i + 2);
        // at the start of the line this tests "undefined", which matches
        if (text[i] === '[' && !inDouble && BEFORE_SUBSCRIPT.test(text[i - 1])) {
            const close = closeDelimiter(text, i + 1, '[', ']');
            if (/^\+?=/.test(text.slice(close + 1, close + 3))) {
                const expr = text.slice(i + 1, close);
                refusal ??= checkArithmetic(expr, `[${expr}]=`);
            }
            return undefined;
        }
        EXPANDED_PARAMETER.lastIndex = i;
        const parameter = EXPANDED_PARAMETER.exec(text);
        if (!parameter) return undefined;
        let j = EXPANDED_PARAMETER.lastIndex;
        const name = parameter[0].slice(2).replace(/[!#]/, '');
        if (!integers.has(name)) return undefined;
        if (text[j] === '[') j = closeDelimiter(text, j + 1, '[', ']') + 1;
        if (text[j] === ':') j++;
        if (text[j] !== '=') return undefined;
        const value = text.slice(j + 1, closeDelimiter(text, i + 2, '{', '}'));
        const what = `\${${name}:=${value}}`;
        refusal ??= /[$`]/.test(value) ? blockIntegerValue(what) : checkArithmetic(value, what);
        return undefined;
    });
    return refusal;
}

/** Analyse a command line. Returns null if allowed, else { blocked, reason }. */
export function checkCommand(command, state = {}) {
    if (MISREAD_ANSI_C.test(command)) {
        return block(
            "Blocked: a `$'...'` string holding `\\'`, or `\\c` before a quote or backslash; this hook cannot tell " +
                'where bash ends it, so a command after it could go unchecked. Write the text with plain quotes instead.'
        );
    }
    // A directory change this hook cannot follow leaves the working directory
    // unknown for the whole command line. Substitutions are checked before the
    // segments around them, so this is decided first, as a fail-closed reading
    // that does not follow execution order.
    const segments = tokenize(command);
    markPipedGroups(command, segments);
    // The line as written, for a rule the reader's words cannot settle (see sourcedStdinText()).
    state.line = command;
    if (segments.some(untrackedDirectoryChange)) state.cwd = null;
    // Kept on the state, so a substitution or eval string on this line inherits it.
    if (mentionsCdpath(command, segments)) state.cdpath = true;
    if (mentionsLink(command, segments)) state.linking = true;
    const startedInProject = cwdInProject(state);
    const startCwd = state.cwd;
    // One object shared down the chain of child states, as gitFunctions is.
    state.functionCalls ??= {};
    const ghRepoWasUnknown = state.functionCalls.ghRepoUnknown;
    const trapWasSet = state.functionCalls.trapSet;
    // Every function defined on the line, shared the same way: gitFunctions leaves
    // out those of a line that runs only gh.
    state.functions ??= new Set();
    for (const name of functionNames(command)) state.functions.add(name);
    // Functions defined on a line that runs git, kept on the state so an eval
    // string or trap action of this line, which is read apart, still knows them (#272).
    // One set shared down the chain of child states, so a name an eval string or
    // trap action defines reaches the line that holds it.
    state.gitFunctions ??= new Set();
    if (holdsGit(command, state.gitFunctions, 0, true)) for (const name of functionNames(command)) state.gitFunctions.add(name);
    // Kept on the state too, so read, printf -v or a loop giving one a value is refused.
    const integers = integerNames(segments);
    state.integers = new Set(state.integers);
    for (const name of integers) state.integers.add(name);
    // One set shared with the child states, so a nameref an eval string makes
    // still counts for a loop after the eval.
    state.namerefs ??= new Set();
    for (const name of namerefNames(segments)) state.namerefs.add(name);
    for (const expr of arithmeticExpressions(command)) {
        const r = checkArithmetic(expr, `((${expr}`);
        if (r) return r;
    }
    const assigned = checkAssignedArithmetic(command, segments, integers);
    if (assigned) return assigned;
    const written = checkWrittenAssignments(command, state.integers);
    if (written) return written;
    // Read before the rules below, which refuse some of these lines for a reason that
    // hides the real one: `PS4[0]='$(./x)'` looks like a command name that could be cd,
    // and the text of `printf -v PS4 %s '$(./x)'` like a hidden variable name.
    const tracePrompt = tracePromptRefusal(command, segments);
    if (tracePrompt) return tracePrompt;
    const substitutions = extractSubstitutions(command);
    // Taken before the substitutions are read: a call inside one records exports too.
    const exportsText = () => JSON.stringify([state.exportedEnv ?? {}, state.functionCalls.ghRepoUnknown]);
    const exportedBefore = exportsText();
    for (const sub of substitutions) {
        const r = checkCommand(sub, state);
        if (r) return r;
    }
    for (const words of segments) {
        // Set again for each segment: a substitution above, or an eval string a
        // segment before this one ran, checks its own text with this same state
        // and leaves its line there (see sourcedStdinText()).
        state.line = command;
        const r = checkSegment(words, state);
        if (r) return r;
    }
    // A function body is written before the call, so it was read above without the
    // variables set in front of the call or exported after the definition
    // (`f() { git diff; }; GIT_EXTERNAL_DIFF=x f`). Read the line again with them.
    // A trap action is written before it runs too (`trap 'git diff' EXIT; export GIT_EXTERNAL_DIFF=x`).
    // The same when this text made the GH_REPO repository unknown (forgetGhRepo());
    // if it was unknown before, the first reading knew, so nesting does not repeat the work.
    const ghRepoForgotten = state.functionCalls.ghRepoUnknown && !ghRepoWasUnknown;
    // A function written above the trap was read before the trap was known, so a call
    // in its body with a variable in front recorded nothing: read the line again.
    const trapNewlySet = state.functionCalls.trapSet && !trapWasSet && state.functions.size > 0;
    if (ghRepoForgotten || trapNewlySet || (state.functionCalls.seen && Object.keys(state.exportedEnv ?? {}).length)) {
        const again = Object.assign(Object.create(state), { cwd: startCwd });
        for (const words of segments) {
            state.line = command;
            const r = checkSegment(words, again);
            if (r) return r;
        }
    }
    // Substitutions were checked before the segments, so without what these export
    // (`export GIT_EXTERNAL_DIFF=x; y=$(git diff)`): check them again with it.
    // Only when this line changed the exports, so nesting does not repeat the work.
    if (exportsText() !== exportedBefore) {
        for (const sub of substitutions) {
            const r = checkCommand(sub, Object.assign(Object.create(state), { cwd: startCwd }));
            if (r) return r;
        }
    }
    // Read after every segment's own rules, so a refusal they give keeps its message.
    for (const words of segments) {
        const r = execInputRefusal(words);
        if (r) return r;
    }
    const shellcheckOpts = shellcheckOptsRefusal(segments);
    if (shellcheckOpts) return shellcheckOpts;
    const several = multipleInputRefusal(command);
    if (several) return several;
    // An eval string or trap action run above may have added git functions, so a
    // wrapper of this line that calls one is collected again before the check.
    if (holdsGit(command, state.gitFunctions, 0, true)) for (const name of functionNames(command)) state.gitFunctions.add(name);
    const called = functionCallRefusal(command, segments, state.gitFunctions);
    if (called) return called;
    let substitutionsRunGit;
    const runGit = () => (substitutionsRunGit ??= substitutions.some((t) => holdsGit(t, state.gitFunctions, 0, true)));
    const grouped = keywordGroupRefusal(segments, runGit, state.gitFunctions) ?? subshellGroupRefusal(command, state.gitFunctions);
    if (grouped) return grouped;
    // A substitution may run after a cd on the same line (`cd /tmp; x=$(git
    // diff a b)`), so a line that left the project checks them again from there.
    if (startedInProject && !cwdInProject(state)) {
        for (const sub of substitutions) {
            const r = checkCommand(sub, Object.create(state));
            if (r) return r;
        }
    }
    return null;
}

// ---------------------------------------------------------------------------
// Entry point
// ---------------------------------------------------------------------------

export function main(check = checkCommand, budgetMs = BUDGET_MS) {
    // Claude Code blocks only on exit 2; any other failure (an uncaught
    // exception exits 1) lets the command run. So nothing may escape this function.
    try {
        let payload;
        try {
            payload = JSON.parse(readFileSync(0, 'utf8'));
        } catch {
            process.stderr.write('guard-bash: could not parse hook input as JSON; blocking (fail closed).\n');
            process.exit(2);
        }
        if (payload?.tool_name && payload.tool_name !== 'Bash') process.exit(0);
        const command = payload?.tool_input?.command;
        if (typeof command !== 'string' || !command.trim()) process.exit(0);

        startBudget(budgetMs);
        const result = check(command, typeof payload?.cwd === 'string' ? { cwd: payload.cwd } : {});
        if (result) {
            process.stderr.write(`guard-bash: ${result.reason}\n`);
            process.exit(2);
        }
    } catch (err) {
        if (err instanceof OverBudget) {
            process.stderr.write(`guard-bash: ${err.message}\n${GUIDANCE}\n`);
            process.exit(2);
        }
        process.stderr.write(`guard-bash: internal error (${err?.message ?? err}); blocking (fail closed).\n`);
        process.exit(2);
    }
    process.exit(0);
}

/** True when this file is the program being run (also through a symlink); never fails open. */
function isMain() {
    const arg = process.argv[1];
    if (!arg) return false;
    const self = fileURLToPath(import.meta.url);
    if (resolve(arg) === self) return true;
    try {
        return realpathSync(arg) === self;
    } catch {
        // Cannot tell: assume we are the hook if the file is named like it.
        return basename(arg) === 'guard-bash.mjs';
    }
}

if (isMain()) main();
