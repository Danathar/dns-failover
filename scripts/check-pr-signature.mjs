#!/usr/bin/env node
/**
 * Pull-request-time half of the agent audit's `signature` and `linked-issue`
 * requirements.
 *
 * `scripts/ai-audit-report.mjs` reads merged pull requests weekly and flags an
 * agent PR whose body has no `-- hive: agent=...` line (the older
 * `— hive: agent=...` also counts) or no linked issue; by then the body can no
 * longer be fixed. `.github/workflows/agent-signature.yml` runs this script on
 * an open agent PR instead, so either can be added before merge.
 *
 * It uses the audit's own `findSignature`, so the two checks cannot disagree
 * about what counts as a signature line (fenced code blocks are skipped the
 * same way).
 *
 * The audit reads the links GitHub resolved (`closingIssuesReferences`), which
 * this check does not have, so it looks for the text that creates one: a
 * closing keyword before `#N` or `Danathar/dns-failover#N`, anywhere on a line,
 * outside fenced blocks and inline code. For a PR the Hive App opened, the
 * audit's own `hiveLinkNote` (`Refs #N` or `No issue: <reason>`) also passes.
 * It does not look up whether issue N exists.
 *
 * Input: the PR body in the `PR_BODY` environment variable and its author's
 * login in `PR_AUTHOR` (the workflow sets both through `env:`, never by
 * expanding them into the script).
 * Exit codes: 0 the body has a signature line and an issue link; 1 either is
 * missing.
 */

import { fileURLToPath } from 'node:url';
import { REPO, findSignature, hiveLinkNote, unfencedLines } from './ai-audit-report.mjs';

// GitHub's closing keywords, then an issue of this repository.
const CLOSING_REF = new RegExp(
    `\\b(?:close[sd]?|fix(?:es|ed)?|resolve[sd]?)(?::\\s*|\\s+)(?:${REPO})?#\\d+(?![\\w-])`,
    'i',
);
// A code span on one line: a run of backticks up to the next run of the same length.
const INLINE_CODE = /(?<!`)(`+)(?!`).*?(?<!`)\1(?!`)/g;

/** True when the body, as written by `author`, links an issue or says why not. */
export function hasIssueLink(body, author) {
    // A span becomes one backtick, so the words around it do not join up.
    const closes = unfencedLines(body).some((line) => CLOSING_REF.test(line.replace(INLINE_CODE, '`')));
    return closes || hiveLinkNote({ author: { login: author }, body }) !== null;
}

/**
 * Runs the check; returns the exit code. The body is never echoed: it is
 * attacker-editable text and could carry workflow commands.
 */
export function main(env = process.env, stdout = process.stdout, stderr = process.stderr) {
    const signed = findSignature(env.PR_BODY) !== null;
    const linked = hasIssueLink(env.PR_BODY, env.PR_AUTHOR);
    if (signed) {
        stdout.write('The pull request body has a `-- hive: agent=...` signature line.\n');
    } else {
        stderr.write(
            '::error::The pull request body has no `-- hive: agent=<name> ...` signature line ' +
                '(outside code blocks; the older `— hive:` spelling is still accepted). The weekly agent audit (agent-audit.yml) will flag this ' +
                'PR once merged. Edit the PR description to add the line; this check reruns on edit.\n',
        );
    }
    if (linked) {
        stdout.write('The pull request body links an issue or says why there is none.\n');
    } else {
        stderr.write(
            '::error::The pull request body has no issue link (outside code). Add `Closes #<N>` for an issue of ' +
                'this repository; a pull request opened by the Hive App may instead have a line starting `Refs #<N>` ' +
                'or `No issue: <reason>`. Unless GitHub links an issue some other way, the weekly agent audit ' +
                '(agent-audit.yml) will flag this PR once merged. Edit the PR description; this check reruns on edit.\n',
        );
    }
    return signed && linked ? 0 : 1;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
    process.exitCode = main();
}
