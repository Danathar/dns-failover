import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(here, '..', '..');
const config = JSON.parse(
    fs.readFileSync(path.join(repoRoot, 'renovate.json'), 'utf8'),
);

test('renovate.json keeps the recommended preset and schema', () => {
    assert.equal(
        config.$schema,
        'https://docs.renovatebot.com/renovate-schema.json',
    );
    assert.ok(config.extends.includes('config:recommended'));
});

test('renovate.json requires dashboard approval for workflow-file updates', () => {
    const rule = (config.packageRules ?? []).find(
        (r) =>
            Array.isArray(r.matchFileNames) &&
            r.matchFileNames.includes('.github/workflows/**'),
    );
    assert.ok(
        rule,
        'a packageRule must match .github/workflows/** (workflow updates wait for the owner to approve them on the Dependency Dashboard)',
    );
    assert.equal(rule.dependencyDashboardApproval, true);
    assert.ok(
        typeof rule.description === 'string' && rule.description.length > 0,
        'the rule must say why it exists',
    );
});

const ROUTINE_UPDATE_TYPES = ['minor', 'patch', 'digest', 'pin', 'pinDigest'];
const LABEL = 'hive-review';
const rules = config.packageRules ?? [];

function globToRegExp(glob) {
    const escaped = glob
        .replace(/[.+^${}()|[\]\\]/g, '\\$&')
        .replace(/\*\*/g, '\u0000')
        .replace(/\*/g, '[^/]*')
        .replace(/\u0000/g, '.*');
    return new RegExp(`^${escaped}$`);
}

// Minimal model of how Renovate applies packageRules: every matching rule is
// merged in order, and a later rule's `labels` replaces an earlier one's.
// Only the matchers this repository's rules use are modelled; a rule with an
// unmodelled matcher fails the test instead of being silently skipped.
const MODELLED = new Set([
    'description',
    'matchUpdateTypes',
    'matchPackageNames',
    'matchFileNames',
    'labels',
    'automerge',
    'dependencyDashboardApproval',
    'minimumReleaseAge',
]);

function ruleMatches(rule, dep) {
    for (const key of Object.keys(rule)) {
        assert.ok(
            MODELLED.has(key),
            `renovate-config.test.mjs does not model "${key}"; teach ruleMatches() about it`,
        );
    }
    if (
        rule.matchUpdateTypes &&
        !rule.matchUpdateTypes.includes(dep.updateType)
    ) {
        return false;
    }
    if (
        rule.matchPackageNames &&
        !rule.matchPackageNames.some((n) => globToRegExp(n).test(dep.packageName))
    ) {
        return false;
    }
    if (
        rule.matchFileNames &&
        !rule.matchFileNames.some((g) => globToRegExp(g).test(dep.fileName))
    ) {
        return false;
    }
    return true;
}

function effectiveLabels(dep) {
    let labels = [];
    for (const rule of rules) {
        if (ruleMatches(rule, dep) && Array.isArray(rule.labels)) {
            labels = rule.labels;
        }
    }
    return labels;
}

const labellingIndex = rules.findIndex(
    (r) => Array.isArray(r.labels) && r.labels.includes(LABEL),
);
const automergeOff = rules.filter((r) => r.automerge === false);

test('renovate.json has one rule that labels routine updates hive-review', () => {
    assert.notEqual(labellingIndex, -1, `a packageRule must add ${LABEL}`);
    const rule = rules[labellingIndex];
    assert.deepEqual(rule.labels, [LABEL]);
    assert.deepEqual(rule.matchUpdateTypes, ROUTINE_UPDATE_TYPES);
    assert.equal(
        rules.filter((r) => (r.labels ?? []).includes(LABEL)).length,
        1,
    );
    assert.ok(
        typeof rule.description === 'string' &&
            rule.description.includes(LABEL) &&
            /major/i.test(rule.description),
        'the rule must say what the label does and why majors do not get it',
    );
});

test('a routine update gets the hive-review label', () => {
    for (const updateType of ROUTINE_UPDATE_TYPES) {
        assert.deepEqual(
            effectiveLabels({
                updateType,
                packageName: 'example/package',
                fileName: 'requirements.txt',
            }),
            [LABEL],
            `${updateType} update`,
        );
    }
});

test('a major update ends up without the hive-review label', () => {
    assert.deepEqual(
        effectiveLabels({
            updateType: 'major',
            packageName: 'example/package',
            fileName: 'requirements.txt',
        }),
        [],
    );
});

test('every rule that turns automerge off comes after the labelling rule and clears labels', () => {
    for (const rule of automergeOff) {
        assert.ok(
            rules.indexOf(rule) > labellingIndex,
            'a rule with automerge false must come after the labelling rule',
        );
        assert.deepEqual(
            rule.labels,
            [],
            'a rule with automerge false must set labels to [] so the hive does not merge it',
        );
        const packageName = (rule.matchPackageNames ?? ['example/package'])[0];
        for (const updateType of ROUTINE_UPDATE_TYPES) {
            assert.deepEqual(
                effectiveLabels({
                    updateType,
                    packageName,
                    fileName: 'requirements.txt',
                }),
                [],
                `${packageName} ${updateType} update`,
            );
        }
    }
});

// Versions typed into workflow steps are invisible to Renovate's own managers,
// so each needs a custom manager. Versions are not repeated here: an update
// must not have to edit this test.
const workflowDir = '.github/workflows';
const workflows = fs
    .readdirSync(path.join(repoRoot, workflowDir))
    .map((name) => `${workflowDir}/${name}`)
    .sort();

// The files each matchString of a custom manager finds a version in, one entry
// per match. Renovate writes a file pattern that is a regex as "/.../".
function pinsFound(depName) {
    const manager = (config.customManagers ?? []).find(
        (m) => m.depNameTemplate === depName,
    );
    assert.ok(manager, `a customManager must track ${depName}`);
    assert.equal(manager.customType, 'regex');
    const filePatterns = manager.managerFilePatterns.map(
        (p) => new RegExp(p.slice(1, -1)),
    );
    const files = workflows.filter((f) => filePatterns.some((p) => p.test(f)));
    return manager.matchStrings.map((matchString) =>
        files.flatMap((file) => {
            const text = fs.readFileSync(path.join(repoRoot, file), 'utf8');
            return [...text.matchAll(new RegExp(matchString, 'g'))].map((m) => {
                assert.match(m.groups.currentValue, /^\d+\.\d+\.\d+$/);
                return file;
            });
        }),
    );
}

test('a custom manager finds every ruff pin in the workflows', () => {
    assert.deepEqual(pinsFound('ruff'), [
        [
            '.github/workflows/ai-fix.yml',
            '.github/workflows/claude.yml',
            '.github/workflows/nightly-compliance.yml',
        ],
        ['.github/workflows/ci.yml'],
    ]);
});

test('a custom manager finds the Stryker pin in the workflows', () => {
    assert.deepEqual(pinsFound('@stryker-mutator/core'), [
        ['.github/workflows/agent-tooling.yml'],
    ]);
});

test('a custom manager finds every ShellCheck pin and its checksum', () => {
    const manager = (config.customManagers ?? []).find(
        (m) => m.depNameTemplate === 'koalaman/shellcheck',
    );
    assert.ok(manager, 'a customManager must track koalaman/shellcheck');
    assert.equal(manager.customType, 'regex');
    // This datasource moves the download checksum together with the version; a
    // version-only update would fail `sha256sum -c`.
    assert.equal(manager.datasourceTemplate, 'github-release-attachments');
    const filePatterns = manager.managerFilePatterns.map(
        (p) => new RegExp(p.slice(1, -1)),
    );
    let pins = 0;
    for (const file of workflows) {
        const text = fs.readFileSync(path.join(repoRoot, file), 'utf8');
        const declared = [...text.matchAll(/SHELLCHECK_VERSION:/g)].length;
        const found = manager.matchStrings.flatMap((s) => [
            ...text.matchAll(new RegExp(s, 'g')),
        ]);
        assert.equal(found.length, declared, `${file} has an untracked pin`);
        for (const m of found) {
            assert.ok(filePatterns.some((p) => p.test(file)), file);
            assert.match(m.groups.currentValue, /^v\d+\.\d+\.\d+$/);
            assert.match(m.groups.currentDigest, /^[0-9a-f]{64}$/);
        }
        pins += found.length;
    }
    assert.ok(pins > 0, 'no ShellCheck pin found in any workflow');
});
