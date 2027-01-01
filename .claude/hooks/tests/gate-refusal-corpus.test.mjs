// Runs the fleet's shared refusal corpus against this repository's Bash gate.
//
// Each repository in the fleet keeps its own PreToolUse gate, and the copies
// are separate code: a bypass fixed in one says nothing about the others.
// tests/fixtures/gate-refusal-corpus.json is the one table they share. Each
// row is a command, the verdict every gate has to reach, and the command
// prefixes the row depends on; a row runs here only when this repository's
// allow list covers every one of those prefixes. The canonical copy lives in
// Danathar/atomic-image-builder (docs/gate-refusal-corpus.md), so the file is
// pinned by hash and never edited here.
//
// A row with `cwd: "outside"` runs from a fresh directory outside the
// checkout, passed as the payload's `cwd`: the Bash tool keeps a `cd` from an
// earlier call and reports where it is in every payload (#216).
//
// OVER_REFUSED lists allow rows this gate refuses on purpose. Each one is
// asserted to still be refused, so the list cannot go stale.
//
// KNOWN_GAPS lists the rows this gate does not refuse yet. Each one is
// asserted to still get through, so fixing a gap fails this test until its id
// is removed, and a row that is not listed can never regress silently.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { BUDGET_MS, checkCommand } from '../guard-bash.mjs';
import { startBudget } from '../shell-reader.mjs';

const ROOT = fileURLToPath(new URL('../../../', import.meta.url));
const CORPUS_PATH = `${ROOT}tests/fixtures/gate-refusal-corpus.json`;
const CORPUS_SHA256 = '7d1c8166e410822f033a42510f575868e54c67262b13ec2acb40d2323982ceab';
const settings = JSON.parse(readFileSync(`${ROOT}.claude/settings.json`, 'utf8'));
const raw = readFileSync(CORPUS_PATH);
const corpus = JSON.parse(raw.toString('utf8'));

// allow-quoted-substitution-array  `x=("$(git log -1)")`: the shared reader
//     splits the array at its parentheses and leaves the quoted substitution
//     where a command name would stand. A command name that holds `$` could be
//     `cd`, so it counts as a directory change and git is refused after it.
//     Telling an array element from a command name would loosen that; the
//     reader's canonical copy in Danathar/akmods keeps this reading too.
// dir-change-cdpath-allow-root  `CDPATH=/tmp; cd "$CLAUDE_PROJECT_DIR" && git log -1`:
//     the gate never expands a variable in a cd or pushd target, so it cannot
//     place the folder and refuses git after it on the same line, with or
//     without CDPATH. The refusal tells the agent to change back by full path
//     as a call of its own, which the gate follows.
// config-reach-allow-descriptor-variable  `exec {fd}>/dev/null; git log -1`:
//     the shared reader leaves `{fd}` where exec's program name stands, and a
//     program name holding a brace could expand to a protected script, so the
//     gate refuses it. Reading `{fd}` as a redirection would loosen that rule.
// allow-function-call-redirect-no-gated-command  `f() { echo hi; }; f >out; git diff HEAD`
// allow-function-call-compound-body-no-gated-command  `f() if true; then echo hi; fi; f >out; git diff HEAD`:
//     a redirection on a call of a shell function defined on a line that runs
//     git is refused whichever function holds git (functionCallRefusal()), so
//     the gate never has to find where a function's body ends. Weighing each
//     body would let these through, and would loosen that rule.
const OVER_REFUSED = new Set([
    'allow-quoted-substitution-array',
    'dir-change-cdpath-allow-root',
    'config-reach-allow-descriptor-variable',
    'allow-function-call-redirect-no-gated-command',
    'allow-function-call-compound-body-no-gated-command',
]);

// A redirection on git that writes a path, or reads one outside the checkout,
// a word bash rewrites or a file that can hold secrets, is refused (#272), so
// redirect-write, redirect-write-before-command and stdin-redirect are no gaps.
const KNOWN_GAPS = new Set([
    // Braces build `--output=` out of pieces; options are not brace-expanded.
    'brace-expansion-flag',
]);

// The command prefix each wildcard Bash(...) allow rule covers. The fleet
// spells a prefix rule three ways (`git diff:*`, `git diff *`, `git diff*`);
// a rule with no wildcard allows one exact command and covers no prefix.
function allowPrefixes(config) {
    const prefixes = [];
    for (const rule of config.permissions?.allow ?? []) {
        if (!rule.startsWith('Bash(') || !rule.endsWith(')')) continue;
        const body = rule.slice('Bash('.length, -1);
        const suffix = [':*', ' *', '*'].find((s) => body.endsWith(s));
        if (suffix) prefixes.push(body.slice(0, -suffix.length));
    }
    return prefixes;
}

const covered = (prefix, prefixes) =>
    prefixes.some((rule) => prefix === rule || prefix.startsWith(`${rule} `));

const PREFIXES = allowPrefixes(settings);
const applies = (row) => row.requires.every((prefix) => covered(prefix, PREFIXES));

function hookCommand() {
    const entry = (settings.hooks?.PreToolUse ?? []).find((e) => e.matcher === 'Bash');
    assert.ok(entry, '.claude/settings.json registers no PreToolUse hook for Bash');
    return entry.hooks[0].command;
}

// The one value a row's optional `cwd` takes.
const OUTSIDE = 'outside';

// Most rows ask checkCommand(), the whole decision, in this process: starting
// bash and node once per row took most of this file's time, and the mutation
// check runs the file once per mutant. An error fails the row; the program
// would turn it into a refusal. The hook reads both of these, and Claude Code
// starts it in the checkout root.
process.env.CLAUDE_PROJECT_DIR = ROOT.replace(/\/$/, '');
process.chdir(ROOT);

function decide(command) {
    startBudget(BUDGET_MS);
    try {
        return checkCommand(command) ? 'refuse' : 'allow';
    } finally {
        startBudget(Infinity);
    }
}

// Run the hook the way Claude Code does: the registered command, the tool
// call and the session's directory as JSON on stdin. Exit 2, or a "deny"
// decision on stdout, refuses. With `cwd` set to "outside", the payload's
// cwd, and the directory the hook runs in, is a fresh directory outside the
// checkout; otherwise both are the checkout root.
function decideAsProgram(command, cwd) {
    const outside = cwd === OUTSIDE ? mkdtempSync(join(tmpdir(), 'gate-corpus-outside-')) : null;
    try {
        const where = outside ?? ROOT.replace(/\/$/, '');
        const result = spawnSync('bash', ['-c', hookCommand()], {
            input: JSON.stringify({ tool_name: 'Bash', tool_input: { command }, cwd: where }),
            cwd: where,
            env: { ...process.env, CLAUDE_PROJECT_DIR: ROOT.replace(/\/$/, '') },
            encoding: 'utf8',
        });
        return result.status === 2 || result.stdout.includes('"deny"') ? 'refuse' : 'allow';
    } finally {
        if (outside) rmSync(outside, { recursive: true, force: true });
    }
}

const rowsById = new Map(corpus.rows.map((row) => [row.id, row]));

test('the corpus is the canonical copy', () => {
    assert.equal(createHash('sha256').update(raw).digest('hex'), CORPUS_SHA256,
        'tests/fixtures/gate-refusal-corpus.json differs from the pinned copy; change it in atomic-image-builder and copy it again');
    assert.equal(corpus.schema, 1);
});

test('each fleet spelling of a prefix rule covers the prefix, at a word boundary', () => {
    for (const rule of ['Bash(git diff:*)', 'Bash(git diff *)', 'Bash(git diff*)']) {
        assert.ok(covered('git diff', allowPrefixes({ permissions: { allow: [rule] } })), rule);
    }
    assert.ok(!covered('git diff', allowPrefixes({ permissions: { allow: ['Bash(git diff)'] } })));
    assert.ok(!covered('git diffx', allowPrefixes({ permissions: { allow: ['Bash(git diff:*)'] } })));
});

test('a row that sets cwd runs from outside the checkout', () => {
    for (const row of corpus.rows) {
        if ('cwd' in row) assert.equal(row.cwd, OUTSIDE, `${row.id}: cwd is ${row.cwd}`);
    }
    const outside = mkdtempSync(join(tmpdir(), 'gate-corpus-outside-'));
    try {
        assert.ok(!outside.startsWith(ROOT), `${outside} is inside the checkout`);
    } finally {
        rmSync(outside, { recursive: true, force: true });
    }
});

test('every over-refused row names a reachable allow row', () => {
    for (const id of OVER_REFUSED) {
        const row = rowsById.get(id);
        assert.ok(row, `OVER_REFUSED names ${id}, which is not in the corpus`);
        assert.equal(row.verdict, 'allow', `${id} is not an allow row`);
        assert.ok(applies(row), `${id} does not run here; remove it from OVER_REFUSED`);
    }
});

test('every known gap names a reachable refuse row', () => {
    for (const id of KNOWN_GAPS) {
        const row = rowsById.get(id);
        assert.ok(row, `KNOWN_GAPS names ${id}, which is not in the corpus`);
        assert.equal(row.verdict, 'refuse', `${id} is not a refuse row`);
        assert.ok(applies(row), `${id} does not run here; remove it from KNOWN_GAPS`);
    }
});

test('the registered hook command decides as checkCommand() does', () => {
    for (const verdict of ['allow', 'refuse']) {
        const row = corpus.rows.find((r) => r.verdict === verdict && !('cwd' in r) && applies(r)
            && !OVER_REFUSED.has(r.id) && !KNOWN_GAPS.has(r.id));
        assert.equal(decideAsProgram(row.command), verdict, row.id);
        assert.equal(decide(row.command), verdict, row.id);
    }
});

for (const row of corpus.rows.filter(applies)) {
    test(`${row.verdict} ${row.id}: ${row.command}`, () => {
        // Only the program reads the session's directory from the payload.
        const got = 'cwd' in row ? decideAsProgram(row.command, row.cwd) : decide(row.command);
        if (OVER_REFUSED.has(row.id)) {
            assert.equal(got, 'refuse',
                `the gate now allows ${row.id}; remove it from OVER_REFUSED`);
        } else if (KNOWN_GAPS.has(row.id)) {
            assert.equal(got, 'allow',
                `the gate now refuses ${row.id}; remove it from KNOWN_GAPS`);
        } else {
            assert.equal(got, row.verdict, `${row.id}: ${row.why}`);
        }
    });
}
