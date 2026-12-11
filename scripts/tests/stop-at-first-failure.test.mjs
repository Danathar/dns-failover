// Tests for scripts/stop-at-first-failure.mjs, the preload that ends a guard
// test file at its first failing test during a mutation run (#256).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const PRELOAD = new URL('../stop-at-first-failure.mjs', import.meta.url).href;

// A test file whose tests each leave a marker file named after them, so what
// ran is read from disk and not from reporter output.
function testFile(...tests) {
    const body = tests.map(([name, fails]) =>
        `test('${name}', () => { writeFileSync('${name}', ''); ${fails ? "throw new Error('boom');" : ''} });`);
    return ["import { test } from 'node:test';", "import { writeFileSync } from 'node:fs';", ...body, ''].join('\n');
}

function node(files, args) {
    const dir = mkdtempSync(join(tmpdir(), 'stop-first-'));
    try {
        for (const [name, body] of Object.entries(files)) writeFileSync(join(dir, name), body);
        // Without this the inner runner thinks it is nested and runs nothing.
        const env = { ...process.env };
        delete env.NODE_TEST_CONTEXT;
        const r = spawnSync(process.execPath, args, { cwd: dir, env, encoding: 'utf8' });
        const ran = ['first', 'second', 'third', 'other'].filter((n) => existsSync(join(dir, n)));
        return { status: r.status, output: r.stdout + r.stderr, ran };
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
}

const FAILING = {
    'a.test.mjs': testFile(['first'], ['second', true], ['third']),
    'b.test.mjs': testFile(['other']),
};

test('a failing test ends its own file, fails the run and leaves other files alone', () => {
    const r = node(FAILING, ['--test', '--import', PRELOAD, 'a.test.mjs', 'b.test.mjs']);
    assert.equal(r.status, 1, r.output);
    assert.deepEqual(r.ran, ['first', 'second', 'other'], r.output);
    // The thrown error itself, not the runner's ERR_TEST_FAILURE wrapper.
    assert.match(r.output, /stopped at the first failing test: second\nError: boom\n/);
});

test('a passing run runs every test and exits 0', () => {
    const files = { 'a.test.mjs': testFile(['first'], ['second'], ['third']), 'b.test.mjs': testFile(['other']) };
    const r = node(files, ['--test', '--import', PRELOAD, 'a.test.mjs', 'b.test.mjs']);
    assert.equal(r.status, 0, r.output);
    assert.deepEqual(r.ran, ['first', 'second', 'third', 'other'], r.output);
});

test('outside the test runner the preload does nothing', () => {
    const r = node(FAILING, ['--import', PRELOAD, 'a.test.mjs']);
    assert.equal(r.status, 1, r.output);
    assert.deepEqual(r.ran, ['first', 'second', 'third'], r.output);
});
