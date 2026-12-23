// The report job of .github/workflows/nightly-compliance.yml, run the way the
// runner runs it, with a stand-in `gh` that records every call. The job opens
// or comments on the tracking issue when a run fails, and closes it when a
// later run on main passes (issue #306 stayed open after the nightly went
// green, until a person closed it).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const WORKFLOW = path.resolve(here, '..', '..', '.github', 'workflows', 'nightly-compliance.yml');
const REPO = 'Danathar/dns-failover';
const RUN_URL = `https://github.com/${REPO}/actions/runs/123`;
const MARKER = '<!-- hive:closes-on-next-run -->';

const workflowLines = () => fs.readFileSync(WORKFLOW, 'utf8').split('\n');

// The lines of the `report` job, up to the end of the file (it is the last job).
function reportJob() {
    const lines = workflowLines();
    const at = lines.indexOf('  report:');
    assert.notEqual(at, -1, 'nightly-compliance.yml has no "report" job');
    return lines.slice(at);
}

// The job's one `run: |` script with the YAML indentation removed.
function reportScript() {
    const job = reportJob();
    const at = job.indexOf('        run: |');
    assert.notEqual(at, -1, 'the report job has no "run: |" step');
    const body = [];
    for (const line of job.slice(at + 1)) {
        if (line !== '' && !line.startsWith('          ')) break;
        body.push(line.slice(10));
    }
    return body.join('\n');
}

// Runs the script. `existing` is the open tracking issue's number ('' for none).
// Returns every `gh` call that writes (everything but `gh issue list`).
function runReport({ results = {}, ref = 'refs/heads/main', existing = '' } = {}) {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'nightly-report-'));
    try {
        const log = path.join(dir, 'gh.log');
        fs.writeFileSync(
            path.join(dir, 'gh'),
            '#!/usr/bin/env node\n' +
                "const fs = require('node:fs');\n" +
                'const args = process.argv.slice(2);\n' +
                "fs.appendFileSync(process.env.GH_LOG, JSON.stringify(args) + '\\n');\n" +
                "if (args[0] === 'issue' && args[1] === 'list') process.stdout.write(process.env.FAKE_EXISTING + '\\n');\n",
            { mode: 0o755 },
        );
        const r = spawnSync('bash', ['-e', '-c', reportScript()], {
            encoding: 'utf8',
            env: {
                PATH: `${dir}${path.delimiter}${process.env.PATH}`,
                GH_LOG: log,
                FAKE_EXISTING: existing,
                GH_TOKEN: 'not-a-token',
                GH_REPO: REPO,
                TITLE: 'Nightly compliance failing',
                REF: ref,
                UNIT: 'success',
                LINT: 'success',
                POLICIES: 'success',
                E2E: 'success',
                GUARD_FILES: 'success',
                ...results,
                GITHUB_SERVER_URL: 'https://github.com',
                GITHUB_REPOSITORY: REPO,
                GITHUB_RUN_ID: '123',
            },
        });
        assert.equal(r.status, 0, `the report script failed:\n${r.stdout}\n${r.stderr}`);
        const calls = fs.existsSync(log)
            ? fs.readFileSync(log, 'utf8').trim().split('\n').filter(Boolean).map((l) => JSON.parse(l))
            : [];
        return calls.filter((c) => !(c[0] === 'issue' && c[1] === 'list'));
    } finally {
        fs.rmSync(dir, { recursive: true, force: true });
    }
}

const flag = (call, name) => call[call.indexOf(name) + 1];

test('a green run on main closes the open tracking issue and links the run', () => {
    const writes = runReport({ existing: '306' });
    assert.equal(writes.length, 1, `expected one gh write, got ${JSON.stringify(writes)}`);
    const [call] = writes;
    assert.deepEqual(call.slice(0, 2), ['issue', 'close'], `a green run on main must close the issue, got: gh ${call.join(' ')}`);
    assert.ok(call.includes('306'));
    assert.equal(flag(call, '--repo'), REPO);
    assert.equal(flag(call, '--reason'), 'completed');
    assert.ok(flag(call, '--comment').includes(RUN_URL), 'the close comment links the green run');
});

test('a green run on main with no open tracking issue writes nothing', () => {
    assert.deepEqual(runReport({ existing: '' }), []);
});

test('a green run on another branch closes nothing', () => {
    assert.deepEqual(runReport({ existing: '306', ref: 'refs/heads/some-branch' }), []);
});

test('a failed run opens an issue that says it closes itself and carries the hive marker', () => {
    const writes = runReport({ results: { GUARD_FILES: 'failure' } });
    assert.equal(writes.length, 1, `expected one gh write, got ${JSON.stringify(writes)}`);
    const [call] = writes;
    assert.deepEqual(call.slice(0, 2), ['issue', 'create']);
    assert.equal(flag(call, '--repo'), REPO);
    assert.equal(flag(call, '--title'), 'Nightly compliance failing');
    const body = flag(call, '--body');
    assert.match(body, /shared guard files \(failure\);/);
    assert.ok(body.includes(`Run: ${RUN_URL}`));
    assert.ok(body.split('\n').includes(MARKER), `the body needs ${MARKER} on a line of its own:\n${body}`);
    assert.doesNotMatch(body, /not closed automatically/);
});

test('a failed or cancelled run comments on the open issue and never closes it', () => {
    for (const results of [{ E2E: 'failure' }, { UNIT: 'cancelled' }]) {
        const writes = runReport({ results, existing: '306' });
        assert.equal(writes.length, 1, `expected one gh write, got ${JSON.stringify(writes)}`);
        assert.deepEqual(writes[0].slice(0, 2), ['issue', 'comment']);
        assert.ok(writes[0].includes('306'));
    }
});

test('the report job runs after every run, so a green one can close the issue', () => {
    const job = reportJob().join('\n');
    assert.match(job, /^ {4}if: \$\{\{ always\(\) \}\}$/m);
    assert.match(job, /^ {6}issues: write$/m);
    assert.match(job, /^ {10}REF: \$\{\{ github\.ref \}\}$/m);
});
