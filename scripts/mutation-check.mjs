#!/usr/bin/env node
// Mutation check on the lines a pull request changes (advisory, #134).
//
// A guard-hook fix can merge with every test green and still have lines no
// test notices when they are broken; until now a later hand mutation audit
// found those, and a test-only PR pinned them. This script does that audit
// for the changed lines of each pull request:
//   1. `git diff -U0 <base>...HEAD` gives the added and changed lines of the
//      guard hook and its shared reader (.claude/hooks/*.mjs) and of the
//      helper scripts (scripts/*.mjs). Tests are never mutated.
//   2. Each group runs StrykerJS once with its built-in `command` test runner
//      and `--mutate file:start-end` ranges: hook files against the hook
//      tests and the shared refusal corpus, a script against its own
//      scripts/tests/<name>.test.mjs. .claude/hooks/tests/shell-reader.test.mjs
//      is never in a command: it pins the reader's hash, so it fails for every
//      mutant and would count each one as killed. A group with many changed
//      lines is split into several runs of whole ranges (chunkRanges); a
//      range longer than one run is first cut between top-level items
//      (splitRange). The hook command preloads stop-at-first-failure.mjs,
//      so a hook test file stops at the first test that catches a mutant
//      (#256).
//   3. A full guard test run takes about 30 s per mutant, so a large hook
//      change can outlast the CI job. After --budget-minutes (default 40) the
//      check stops Stryker, and the lines it did not reach are listed as not
//      checked; the runs it finished are still reported.
//   4. Every mutant the tests did not notice (Survived or NoCoverage) that is
//      not an accepted entry in .mutation-survivors.json is reported, with a
//      ready-to-fill ledger entry, on stdout and in the step summary.
// Exit status: 0 nothing new, 1 a new survivor (or a changed script with no
// test file, or changed lines the time budget did not reach), 2 the check
// could not run (bad arguments, git or Stryker failure, unreadable ledger or
// report).
// Usage: node scripts/mutation-check.mjs [--base <ref>] [--stryker <bin>]
//        [--ledger <file>] [--root <dir>] [--budget-minutes <n>] [--dry-run]
//        [--report <json>]...
// --budget-minutes 0 runs with no time budget.
// --dry-run prints the Stryker runs it would start and stops. --report skips
// git and Stryker and checks existing Stryker JSON reports against the ledger.
// Stryker is not a dependency of this repository: CI installs a pinned copy
// outside the checkout and passes its binary with --stryker. See
// docs/quality.md.
import { appendFileSync, existsSync, readFileSync, readdirSync, rmSync } from 'node:fs';
import { isAbsolute, relative, resolve } from 'node:path';
import { execFileSync, spawn } from 'node:child_process';
import { pathToFileURL } from 'node:url';

export const LEDGER = '.mutation-survivors.json';
export const CONFIG = 'stryker.config.mjs';
// tempDirName in stryker.config.mjs: removed after a run is stopped.
export const STRYKER_TMP = '.stryker-tmp';
export const SURVIVING = new Set(['Survived', 'NoCoverage']);
// A full guard test run takes about 30 s and runs once per mutant, so a large
// hook change can take longer than the CI job may run. The check stops
// starting and stops running Stryker after this many minutes and reports the
// runs it finished; the CI job's own limit is 45 minutes.
export const BUDGET_MINUTES = 40;
// Changed lines per Stryker run (see chunkRanges). Each run repeats one
// initial test run, so smaller runs cost more in total.
export const CHUNK_LINES = 20;

// The tests that exercise the guard hook and its reader. shell-reader.test.mjs
// is left out on purpose (see the header).
export const HOOK_TESTS = ['.claude/hooks/tests/guard-bash.test.mjs', '.claude/hooks/tests/gate-refusal-corpus.test.mjs'];
export const HASH_PIN_TESTS = new Set(['.claude/hooks/tests/shell-reader.test.mjs']);
// Preloaded for HOOK_TESTS only (#256).
export const STOP_AT_FIRST_FAILURE = './scripts/stop-at-first-failure.mjs';

const HOOK_SOURCE = /^\.claude\/hooks\/[^/]+\.mjs$/;
const SCRIPT_SOURCE = /^scripts\/([^/]+)\.mjs$/;

function unquote(path) {
    if (!path.startsWith('"')) return path;
    return JSON.parse(path);
}

/**
 * Added or changed line ranges per file from `git diff -U0` output. Hunks
 * that only delete lines add nothing: there is no new line to mutate.
 * Adjacent or overlapping ranges are merged.
 * @param {string} diff
 * @returns {Map<string, {start: number, end: number}[]>} 1-based, inclusive
 */
export function parseDiff(diff) {
    const out = new Map();
    let file = null;
    // New-side lines still owed to the current hunk, so an added line that
    // itself starts with "++ " is read as content, not as a file header.
    // Removed lines and "\ No newline" markers never look like a header, so
    // only added and context lines are counted.
    let newLeft = 0;
    for (const line of diff.split('\n')) {
        if (newLeft > 0 && (line.startsWith('+') || line.startsWith(' '))) {
            newLeft--;
            continue;
        }
        if (line.startsWith('+++ ')) {
            // A deleted file's target is /dev/null; its hunks add no line.
            file = unquote(line.slice(4)).replace(/^b\//, '');
            continue;
        }
        const hunk = /^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@/.exec(line);
        if (!hunk) continue;
        newLeft = hunk[2] === undefined ? 1 : Number(hunk[2]);
        if (file === null || newLeft === 0) continue;
        const start = Number(hunk[1]);
        const ranges = out.get(file) ?? [];
        ranges.push({ start, end: start + newLeft - 1 });
        out.set(file, ranges);
    }
    for (const [f, ranges] of out) {
        ranges.sort((a, b) => a.start - b.start);
        const merged = [];
        for (const r of ranges) {
            const last = merged.at(-1);
            if (last && r.start <= last.end + 1) {
                last.end = Math.max(last.end, r.end);
            } else {
                merged.push({ ...r });
            }
        }
        out.set(f, merged);
    }
    return out;
}

/**
 * Which tests a changed file is mutated against.
 * @param {string} file repository-relative path
 * @param {string[]} testFiles repository-relative scripts/tests/*.test.mjs files that exist
 * @returns {{name: string, tests: string[]}|null} null when the file is not mutated;
 *   a script with no test file gets an empty `tests`
 */
export function groupFor(file, testFiles) {
    if (HOOK_SOURCE.test(file)) return { name: 'hooks', tests: [...HOOK_TESTS] };
    const m = SCRIPT_SOURCE.exec(file);
    if (!m) return null;
    const own = `scripts/tests/${m[1]}.test.mjs`;
    const tests = testFiles.includes(own) ? [own] : [];
    return { name: `scripts-${m[1]}`, tests };
}

/** The shell command Stryker's command runner runs for each mutant. */
export function testCommand(tests) {
    const preload = tests.includes(HOOK_TESTS[0]) ? `--import ${STOP_AT_FIRST_FAILURE} ` : '';
    return `node --test ${preload}${tests.join(' ')}`;
}

/**
 * Split one test command's ranges into Stryker runs of at most `maxLines`
 * changed lines each, so a time budget that runs out still leaves the runs
 * before it finished and reported. A range is never split: Stryker only
 * mutates code that lies wholly inside one range, so cutting a range in two
 * would drop every mutant of a statement that crosses the cut. A range longer
 * than `maxLines` is a run of its own; splitRange cuts such a range first,
 * where that is safe.
 * @param {{file: string, start: number, end: number}[]} ranges in order
 * @returns {string[][]} `file:start-end` lists, one per run
 */
export function chunkRanges(ranges, maxLines = CHUNK_LINES) {
    const chunks = [];
    let lines = 0;
    for (const { file, start, end } of ranges) {
        const size = end - start + 1;
        if (!chunks.length || lines + size > maxLines) {
            chunks.push([]);
            lines = 0;
        }
        chunks.at(-1).push(`${file}:${start}-${end}`);
        lines += size;
    }
    return chunks;
}

/**
 * Cut one long range into pieces of about `maxLines` lines, so that a time
 * budget which runs out costs one piece, not the whole range: a run the budget
 * stops loses every verdict it had reached. A cut goes before a line where a
 * new top-level item starts (a declaration, or the comment above it, at the
 * left margin) and only when the last non-blank line before it is also at the
 * left margin and is not a comment: the item above has ended, so no statement,
 * and no Stryker mutant, crosses the cut. Neighbouring pieces are joined back
 * up to `maxLines`; a piece with no such line inside stays whole.
 * @param {string[]|null} lines the file's lines (line n is lines[n - 1]), or null when unknown
 * @param {{start: number, end: number}} range 1-based, inclusive
 * @returns {{start: number, end: number}[]} in order, together exactly `range`
 */
export function splitRange(lines, range, maxLines = CHUNK_LINES) {
    const { start, end } = range;
    if (!lines || end > lines.length || end - start + 1 <= maxLines) return [{ start, end }];
    const cuts = [];
    let prev = null;
    for (let n = start; n <= end; n++) {
        const text = lines[n - 1];
        if (!text.trim()) continue;
        // A line starts a top-level item when it is at the margin and is not
        // a closing line, a continuation, or `else`/`catch`/`finally`.
        const starts = /^[A-Za-z_$@#/]/.test(text) && !/^(else|catch|finally)\b/.test(text);
        if (starts && prev !== null && !/^\s|^\/[/*]/.test(prev)) cuts.push(n);
        prev = text;
    }
    const pieces = [];
    let from = start;
    for (const cut of [...cuts, end + 1]) {
        const last = pieces.at(-1);
        if (last && cut - last.start <= maxLines) last.end = cut - 1;
        else pieces.push({ start: from, end: cut - 1 });
        from = cut;
    }
    return pieces;
}

/**
 * The Stryker runs for a set of changed lines, one or more per test command
 * (see chunkRanges), and the changed scripts that have no test file to run.
 * When a test command needs more than one run they are named <group>-1,
 * <group>-2, ...
 * @param {Map<string, {start: number, end: number}[]>} changed from parseDiff
 * @param {string[]} testFiles see groupFor
 * @param {number} maxLines see chunkRanges
 * @param {(file: string) => string[]|null} readLines a changed file's lines at HEAD, or null; a
 *   range longer than `maxLines` is cut with splitRange when they are known
 * @returns {{runs: {name: string, command: string, mutate: string[]}[], untested: string[]}}
 */
export function planRuns(changed, testFiles, maxLines = CHUNK_LINES, readLines = () => null) {
    const groups = new Map();
    const untested = [];
    for (const file of [...changed.keys()].sort()) {
        const ranges = changed.get(file);
        const group = groupFor(file, testFiles);
        if (!group) continue;
        if (!group.tests.length) {
            untested.push(file);
            continue;
        }
        const g = groups.get(group.name) ?? { command: testCommand(group.tests), ranges: [] };
        const lines = readLines(file);
        for (const r of ranges) {
            for (const piece of splitRange(lines, r, maxLines)) g.ranges.push({ file, ...piece });
        }
        groups.set(group.name, g);
    }
    const runs = [];
    for (const [name, g] of groups) {
        const chunks = chunkRanges(g.ranges, maxLines);
        chunks.forEach((mutate, i) => {
            runs.push({ name: chunks.length === 1 ? name : `${name}-${i + 1}`, command: g.command, mutate });
        });
    }
    return { runs, untested };
}

const norm = (s) => s.replace(/\s+/g, ' ').trim();

/**
 * The source text a mutant replaced. Report locations are 1-based lines and
 * 1-based columns, end exclusive.
 */
export function originalText(source, location) {
    const lines = source.split('\n');
    const { start, end } = location;
    if (start.line === end.line) {
        return lines[start.line - 1].slice(start.column - 1, end.column - 1);
    }
    const parts = [lines[start.line - 1].slice(start.column - 1)];
    for (let l = start.line; l < end.line - 1; l++) parts.push(lines[l]);
    parts.push(lines[end.line - 1].slice(0, end.column - 1));
    return parts.join('\n');
}

/**
 * Surviving mutants in a Stryker JSON report (mutation-testing-report-schema).
 * @param {object} report parsed JSON report
 * @param {string} root repository root, to make absolute report paths relative
 */
export function survivors(report, root = process.cwd()) {
    const out = [];
    // `files`, `source` and `mutants` are required by the report schema.
    for (const [key, entry] of Object.entries(report.files)) {
        const file = (isAbsolute(key) ? relative(root, key) : key).replace(/\\/g, '/');
        for (const m of entry.mutants) {
            if (!SURVIVING.has(m.status)) continue;
            out.push({
                file,
                line: m.location.start.line,
                column: m.location.start.column,
                status: m.status,
                mutator: m.mutatorName,
                original: originalText(entry.source, m.location),
                replacement: m.replacement ?? '',
            });
        }
    }
    return out.sort((a, b) =>
        a.file < b.file ? -1 : a.file > b.file ? 1 : a.line - b.line || a.column - b.column,
    );
}

/**
 * Check the ledger's shape. Every entry names the file, mutator, original and
 * replacement text, and a reason it is accepted.
 * @returns {string[]} problems; empty when the ledger is usable
 */
export function validateLedger(ledger) {
    if (!ledger || !Array.isArray(ledger.survivors)) {
        return ['ledger has no "survivors" array'];
    }
    const problems = [];
    ledger.survivors.forEach((e, i) => {
        for (const key of ['file', 'mutator', 'original', 'replacement', 'reason']) {
            if (typeof e?.[key] !== 'string' || (key !== 'replacement' && !e[key].trim())) {
                problems.push(`survivors[${i}]: "${key}" must be a non-empty string`);
            }
        }
    });
    return problems;
}

/**
 * A ledger entry accepts a survivor when file, mutator, original text and
 * replacement all match (whitespace collapsed). Line numbers are not part of
 * the match, so an entry survives edits elsewhere in the file.
 */
export function isAccepted(survivor, ledger) {
    return ledger.survivors.some(
        (e) =>
            e.file === survivor.file &&
            e.mutator === survivor.mutator &&
            norm(e.original) === norm(survivor.original) &&
            norm(e.replacement) === norm(survivor.replacement),
    );
}

/** @returns {{fresh: object[], accepted: object[]}} */
export function evaluate(found, ledger) {
    const fresh = [];
    const accepted = [];
    for (const s of found) (isAccepted(s, ledger) ? accepted : fresh).push(s);
    return { fresh, accepted };
}

export function formatSurvivor(s) {
    const one = (t) => norm(t).slice(0, 80);
    return `${s.file}:${s.line}:${s.column} ${s.mutator} (${s.status}): \`${one(s.original)}\` -> \`${one(s.replacement)}\``;
}

export function ledgerEntry(s) {
    return {
        file: s.file,
        mutator: s.mutator,
        original: s.original,
        replacement: s.replacement,
        reason: 'TODO: why this survivor is equivalent or harmless over-refusal',
    };
}

/**
 * The step-summary text: what is new, how to resolve it, and the ledger
 * entries to fill in when a survivor is accepted rather than tested.
 */
export function summarize(fresh, accepted, untested = [], unchecked = [], budgetMinutes = BUDGET_MINUTES) {
    const lines = ['## Mutation check on changed lines (advisory)', ''];
    if (!fresh.length && !untested.length && !unchecked.length) {
        lines.push(`No new surviving mutants (${accepted.length} accepted in the ledger).`);
        return lines.join('\n');
    }
    if (unchecked.length) {
        lines.push(
            `The ${budgetMinutes}-minute time budget ran out before these changed lines were checked; ` +
                'run the check by hand to see them (see docs/quality.md):',
            '',
            ...unchecked.map((r) => `- ${r}`),
            '',
        );
    }
    if (untested.length) {
        lines.push(
            'Changed scripts with no `scripts/tests/<name>.test.mjs` to run, so no line of them is checked:',
            '',
            ...untested.map((f) => `- ${f}`),
            '',
        );
    }
    if (fresh.length) {
        lines.push(
            `${fresh.length} mutant(s) on changed lines survived: the line can be broken this way without any test failing.`,
            '',
            ...fresh.map((s) => `- ${formatSurvivor(s)}`),
            '',
            'Add a test that fails on each. If a survivor is equivalent (behaves the same) or harmless ' +
                `over-refusal, add its entry below to \`${LEDGER}\` with a real reason instead.`,
            '',
            '```json',
            JSON.stringify(fresh.map(ledgerEntry), null, 4),
            '```',
        );
    }
    lines.push('', `${accepted.length} survivor(s) accepted in the ledger.`);
    return lines.join('\n');
}

function fail(message) {
    console.error(`mutation-check: ${message}`);
    process.exit(2);
}

function parseArgs(argv) {
    const opts = {
        base: 'origin/main',
        ledger: LEDGER,
        root: process.cwd(),
        stryker: null,
        dryRun: false,
        reports: [],
        budgetMinutes: BUDGET_MINUTES,
    };
    for (let i = 0; i < argv.length; i++) {
        const a = argv[i];
        const value = () => {
            const v = argv[++i];
            if (v === undefined || v.startsWith('--')) fail(`${a} needs a value`);
            return v;
        };
        if (a === '--base') opts.base = value();
        else if (a === '--ledger') opts.ledger = value();
        else if (a === '--root') opts.root = value();
        else if (a === '--stryker') opts.stryker = value();
        else if (a === '--report') opts.reports.push(value());
        else if (a === '--budget-minutes') {
            const v = value();
            opts.budgetMinutes = Number(v);
            if (!/^\d+(\.\d+)?$/.test(v)) fail(`--budget-minutes needs a number of minutes, not ${v}`);
        } else if (a === '--dry-run') opts.dryRun = true;
        else fail(`unknown argument ${a}`);
    }
    opts.root = resolve(opts.root);
    return opts;
}

function readJson(path, what) {
    try {
        return JSON.parse(readFileSync(path, 'utf8'));
    } catch (e) {
        return fail(`cannot read ${what} ${path}: ${e.message}`);
    }
}

function changedLines(root, base) {
    try {
        const diff = execFileSync(
            'git',
            ['diff', '-U0', '--no-color', '--no-ext-diff', '--no-renames', '--diff-filter=AM', `${base}...HEAD`],
            { cwd: root, encoding: 'utf8', maxBuffer: 256 * 1024 * 1024 },
        );
        return parseDiff(diff);
    } catch (e) {
        return fail(`git diff against ${base} failed: ${e.message}`);
    }
}

/** The lines of a file as the branch has it (the diff's new side), or null when unreadable. */
function headLines(root, file) {
    try {
        const text = execFileSync('git', ['show', `HEAD:${file}`], {
            cwd: root,
            encoding: 'utf8',
            maxBuffer: 256 * 1024 * 1024,
            stdio: ['ignore', 'pipe', 'ignore'],
        });
        return text.split(/\r?\n/);
    } catch {
        return null;
    }
}

function listTests(root) {
    // scripts/tests always exists: it holds this script's own tests.
    const dir = resolve(root, 'scripts/tests');
    // groupFor only looks for scripts/tests/<name>.test.mjs, so other entries
    // (fixtures, helpers) are harmless.
    return readdirSync(dir).map((n) => `scripts/tests/${n}`);
}

/**
 * One Stryker run. Resolves to its report, or to null when `deadline` (a
 * Date.now() value) passes first: Stryker, its workers and the tests they
 * started are stopped, and Stryker's sandbox directory is removed.
 */
async function runStryker(root, bin, run, deadline) {
    const report = `reports/mutation/${run.name}.json`;
    rmSync(resolve(root, report), { force: true });
    console.log(`\n== ${run.name}: mutating ${run.mutate.length} range(s) against \`${run.command}\``);
    for (const m of run.mutate) console.log(`   ${m}`);
    const env = { ...process.env, MUTATION_TEST_COMMAND: run.command, MUTATION_REPORT: report };
    // Stryker gets a process group of its own, so the whole group can be
    // stopped at once: killing Stryker alone leaves its test commands running.
    const child = spawn(process.execPath, [bin, 'run', CONFIG, '--mutate', run.mutate.join(',')], {
        cwd: root,
        env,
        stdio: 'inherit',
        detached: true,
    });
    const stop = () => {
        try {
            process.kill(-child.pid, 'SIGKILL');
        } catch {
            // The group has already exited.
        }
    };
    // Its own group no longer gets a Ctrl-C or a job cancel, so pass them on.
    const interrupted = (signal) => {
        stop();
        process.exit(signal === 'SIGINT' ? 130 : 143);
    };
    process.once('SIGINT', interrupted);
    process.once('SIGTERM', interrupted);
    let timedOut = false;
    const timer =
        deadline === Infinity
            ? null
            : setTimeout(() => {
                  timedOut = true;
                  stop();
              }, Math.max(0, deadline - Date.now()));
    const r = await new Promise((done) => {
        child.once('error', (error) => done({ status: null, signal: error.code }));
        child.once('exit', (status, signal) => done({ status, signal }));
    });
    clearTimeout(timer);
    process.removeListener('SIGINT', interrupted);
    process.removeListener('SIGTERM', interrupted);
    if (timedOut) {
        rmSync(resolve(root, STRYKER_TMP), { recursive: true, force: true });
        console.log(`\n== ${run.name}: stopped, the time budget ran out`);
        return null;
    }
    if (r.status !== 0) fail(`Stryker (${run.name}) exited with ${r.status ?? r.signal}`);
    // Stryker writes no report when the ranges hold no code it can mutate.
    const path = resolve(root, report);
    return existsSync(path) ? readJson(path, 'Stryker report') : { files: {} };
}

async function main(argv) {
    const opts = parseArgs(argv);
    const deadline = opts.budgetMinutes > 0 ? Date.now() + opts.budgetMinutes * 60_000 : Infinity;
    const ledgerPath = resolve(opts.root, opts.ledger);
    const ledger = existsSync(ledgerPath) ? readJson(ledgerPath, 'ledger') : { survivors: [] };
    const problems = validateLedger(ledger);
    if (problems.length) fail(`${opts.ledger} is malformed:\n  ${problems.join('\n  ')}`);

    const reports = [];
    let untested = [];
    const unchecked = [];
    if (opts.reports.length) {
        for (const p of opts.reports) reports.push(readJson(resolve(opts.root, p), 'Stryker report'));
    } else {
        const plan = planRuns(changedLines(opts.root, opts.base), listTests(opts.root), CHUNK_LINES, (f) => headLines(opts.root, f));
        untested = plan.untested;
        if (opts.dryRun) {
            console.log(JSON.stringify(plan, null, 2));
            return;
        }
        if (!plan.runs.length && !untested.length) {
            console.log(`No hook or script lines changed against ${opts.base}; nothing to mutate.`);
            return;
        }
        if (plan.runs.length) {
            if (!opts.stryker) {
                fail('pass --stryker <path to the stryker binary> (CI installs a pinned copy; see docs/quality.md)');
            }
            const bin = resolve(opts.root, opts.stryker);
            if (!existsSync(bin)) fail(`Stryker binary ${bin} does not exist`);
            for (const run of plan.runs) {
                const report = Date.now() < deadline ? await runStryker(opts.root, bin, run, deadline) : null;
                if (report) reports.push(report);
                else unchecked.push(...run.mutate);
            }
        }
    }

    const { fresh, accepted } = evaluate(
        reports.flatMap((r) => survivors(r, opts.root)),
        ledger,
    );
    const text = summarize(fresh, accepted, untested, unchecked, opts.budgetMinutes);
    console.log(`\n${text}`);
    if (process.env.GITHUB_STEP_SUMMARY) {
        try {
            appendFileSync(process.env.GITHUB_STEP_SUMMARY, `${text}\n`);
        } catch {
            // The summary is a convenience; the exit status is the result.
        }
    }
    if (fresh.length || untested.length || unchecked.length) process.exit(1);
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
    await main(process.argv.slice(2));
}
