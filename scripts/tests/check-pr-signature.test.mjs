import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { spawnSync } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { hasIssueLink, main } from '../check-pr-signature.mjs';
import { AGENT_LOGINS, findSignature } from '../ai-audit-report.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
const WORKFLOW = path.resolve(here, '..', '..', '.github', 'workflows', 'agent-signature.yml');
const SIG = '— hive: agent=scanner backend=claude model=opus';
// The spelling the hive writes since 2026-11-18 (hive v5.322.0).
const CURRENT_SIG = '-- hive: agent=scanner backend=claude model=claude-sonnet-5-5 effort=high claude=2.1.327';

const HIVE = 'danathar-atomic-hive[bot]';

function run(body, author = HIVE) {
    const out = [];
    const err = [];
    const env = body === undefined ? {} : { PR_BODY: body, PR_AUTHOR: author };
    const code = main(env, { write: (s) => out.push(s) }, { write: (s) => err.push(s) });
    return { code, out: out.join(''), err: err.join('') };
}

test('a body with the signature line passes', () => {
    const r = run(`**Summary:** x\n\nRefs #3\n\n${SIG}\n`);
    assert.equal(r.code, 0);
    assert.equal(r.err, '');
    assert.equal(
        r.out,
        'The pull request body has a `-- hive: agent=...` signature line.\n' +
            'The pull request body links an issue or says why there is none.\n',
    );
});

test('a body with the current -- hive: signature line passes', () => {
    for (const body of [`**Summary:** x\n\nRefs #3\n\n${CURRENT_SIG}\n`, `Closes #3\r\n${CURRENT_SIG}\r\n`, `Closes #3\n  ${CURRENT_SIG}  `]) {
        const r = run(body);
        assert.equal(r.code, 0, JSON.stringify(body));
        assert.equal(r.err, '');
    }
});

test('a failing body gets the full error text', () => {
    const r = run('nothing here');
    assert.equal(
        r.err,
        '::error::The pull request body has no `-- hive: agent=<name> ...` signature line ' +
            '(outside code blocks; the older `— hive:` spelling is still accepted). The weekly agent audit (agent-audit.yml) will flag this ' +
            'PR once merged. Edit the PR description to add the line; this check reruns on edit.\n' +
            '::error::The pull request body has no issue link (outside code). Add `Closes #<N>` for an issue of ' +
            'this repository; a pull request opened by the Hive App may instead have a line starting `Refs #<N>` ' +
            'or `No issue: <reason>`. Unless GitHub links an issue some other way, the weekly agent audit ' +
            '(agent-audit.yml) will flag this PR once merged. Edit the PR description; this check reruns on edit.\n',
    );
    assert.equal(r.out, '');
});

// Run as a script (what the workflow does): the entry-point guard must call
// main() and set the exit code from it.
const SCRIPT = path.resolve(here, '..', 'check-pr-signature.mjs');
function runScript(body) {
    const r = spawnSync(process.execPath, [SCRIPT], {
        env: { ...process.env, PR_BODY: body, PR_AUTHOR: HIVE },
        encoding: 'utf8',
    });
    return { code: r.status, out: r.stdout, err: r.stderr };
}

test('run as a script it exits 0 with the signature line and issue link and 1 without', () => {
    const ok = runScript(`Refs #3\n\n${SIG}\n`);
    assert.equal(ok.code, 0);
    assert.match(ok.out, /signature line\.\n/);
    assert.equal(ok.err, '');
    const bad = runScript('nothing here');
    assert.equal(bad.code, 1);
    assert.match(bad.err, /^::error::The pull request body has no /);
    assert.equal(bad.out, '');
});

test('a body without the line, an empty body and no body fail with an error annotation', () => {
    for (const body of [
        'Filed by the scanner agent',
        '',
        undefined,
        '— hive:',
        'see — hive: agent=x',
        '-- hive:',
        'see -- hive: agent=x',
        '-- hive: backend=claude',
        '--- hive: agent=x',
        '--hive: agent=x',
        '\u2013 hive: agent=x',
    ]) {
        const r = run(body);
        assert.equal(r.code, 1, JSON.stringify(body));
        assert.match(r.err, /^::error::The pull request body has no `-- hive: /);
    }
});

test('a signature only inside a code fence does not count, as in the audit', () => {
    assert.equal(run(`Closes #3\nExample:\n\`\`\`\n${SIG}\n\`\`\``).code, 1);
});

test('the body is never echoed into the log', () => {
    const body = `::warning::injected\n${SIG}`;
    const ok = run(body);
    assert.ok(!ok.out.includes('injected') && !ok.err.includes('injected'));
    const bad = run('::warning::injected');
    assert.ok(!bad.out.includes('injected') && !bad.err.includes('injected'));
});

test('the PR-time check agrees with the audit on every body', () => {
    for (const body of [
        SIG,
        `  ${SIG}  `,
        `x\r\n${SIG}\r\n`,
        '— hive: backend=claude agent=x',
        '— hive: agent=',
        '- hive: agent=x',
        CURRENT_SIG,
        `x\r\n${CURRENT_SIG}\r\n`,
        '-- hive: backend=claude agent=x',
        '-- hive: agent=',
        '--- hive: agent=x',
        '\u2013 hive: agent=x',
        `\`\`\`\n${CURRENT_SIG}\n\`\`\``,
        `~~~\n${SIG}\n~~~`,
        `\`\`\`\n${SIG}\n\`\`\`\n${SIG}`,
        'nothing here',
    ]) {
        const linked = `Closes #3\n${body}`;
        assert.equal(run(linked).code, findSignature(linked) ? 0 : 1, JSON.stringify(body));
    }
});

test('a signed body with no issue link fails on the link alone', () => {
    const r = run(`**Summary:** x\n\n${SIG}\n`);
    assert.equal(r.code, 1);
    assert.match(r.out, /signature line\.\n$/);
    assert.match(r.err, /^::error::The pull request body has no issue link /);
});

test('an issue link does not make up for a missing signature', () => {
    const r = run('Closes #3');
    assert.equal(r.code, 1);
    assert.match(r.out, /links an issue/);
    assert.match(r.err, /^::error::The pull request body has no `-- hive: /);
});

test('a closing keyword before an issue of this repository links, for any author', () => {
    for (const body of [
        'Closes #3',
        'close #3',
        'Closed #3',
        'Fix #3',
        'fixes #3',
        'FIXED #3',
        'Resolve #3',
        'resolves #3',
        'Resolved #3',
        'Closes: #3',
        'Closes Danathar/dns-failover#3',
        'closes danathar/DNS-failover#3',
        'This change also fixes #3.',
        'x\r\nCloses #3\r\n',
        'Drop `a` and `b`, which closes #3',
        'A stray ` backtick, closes #3',
        '```\nexample\n```\nCloses #3',
    ]) {
        for (const author of [HIVE, 'octocat', undefined]) {
            assert.equal(hasIssueLink(body, author), true, `${JSON.stringify(body)} by ${author}`);
        }
    }
});

test('code, other repositories and a bare mention are not a link', () => {
    for (const body of [
        undefined,
        '',
        '#3',
        'See #3',
        'This prefixes #3',
        'Closes issue #3',
        'Closes\n#3',
        'Closes #N',
        'Closes #3abc',
        'Closes other/repo#3',
        'Closes Danathar/exult#3',
        'Write `Closes #3` here',
        'Write ``a ` Closes #3`` here',
        'Closes `the` #3',
        '```\nCloses #3\n```',
        '~~~\nCloses #3\n~~~',
        '`Refs #3`',
        '```\nNo issue: example\n```',
        'This Refs #3 in passing',
        'No issue',
    ]) {
        assert.equal(hasIssueLink(body, HIVE), false, JSON.stringify(body));
    }
});

test('Refs and No issue lines link only for the Hive App, as in the audit', () => {
    for (const body of ['Refs #3', 'Refs Danathar/exult#3', 'No issue: typo only']) {
        for (const author of AGENT_LOGINS) {
            assert.equal(hasIssueLink(body, author), true, `${body} by ${author}`);
        }
        for (const author of ['octocat', 'github-actions[bot]', undefined]) {
            assert.equal(hasIssueLink(body, author), false, `${body} by ${author}`);
        }
        assert.equal(run(`${body}\n${SIG}`, 'octocat').code, 1, body);
        assert.equal(run(`${body}\n${SIG}`).code, 0, body);
    }
});

// The workflow is plain YAML; these read it as text, which is enough to hold
// the properties that make it safe and keep it tied to this script.
const wf = () => fs.readFileSync(WORKFLOW, 'utf8');
const code = () => wf().split('\n').filter((l) => !/^\s*#/.test(l)).join('\n');

test('the workflow runs on pull_request only, read-only, and never on pull_request_target', () => {
    const c = code();
    assert.match(c, /^on:\n {2}pull_request:\n {4}types: \[opened, edited, reopened, synchronize\]\n/m);
    assert.doesNotMatch(c, /pull_request_target/);
    assert.match(c, /^permissions:\n {2}contents: read\n\n/m);
    assert.doesNotMatch(c, /: write\b|secrets\./);
});

test('the workflow gates on the audit\'s Hive App login or an ai-fix/ branch', () => {
    const m = /^ {4}if: (.*)$/m.exec(code());
    assert.ok(m, 'job signature has no if:');
    const logins = [...m[1].matchAll(/user\.login == '([^']+)'/g)].map((x) => x[1]);
    assert.deepEqual(logins, ['danathar-atomic-hive[bot]']);
    assert.ok(AGENT_LOGINS.includes(logins[0]));
    assert.match(m[1], /startsWith\(github\.event\.pull_request\.head\.ref, 'ai-fix\/'\)/);
});

test('the workflow passes the body and author through env: and runs this script', () => {
    const c = code();
    assert.match(c, /^jobs:\n {2}signature:\n/m);
    assert.match(c, /^ {10}PR_BODY: \$\{\{ github\.event\.pull_request\.body \}\}$/m);
    assert.match(c, /^ {10}PR_AUTHOR: \$\{\{ github\.event\.pull_request\.user\.login \}\}$/m);
    const runs = [...c.matchAll(/^\s*run: (.*)$/gm)].map((x) => x[1]);
    assert.deepEqual(runs, ['node scripts/check-pr-signature.mjs']);
});
