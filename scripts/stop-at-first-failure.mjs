// Preloaded with `node --test --import` by the mutation check's guard test
// command (#256): a test file exits at its first failing test. One failure
// already counts the mutant as caught, and Node 24 has no option to skip the
// rest of the file. The other test files are not stopped. File-level `after`
// hooks do not run on this exit, so a file's temporary directories stay
// behind. Normal test runs do not load this.
import { writeSync } from 'node:fs';
import { afterEach } from 'node:test';

// Only in the process the runner starts for each file, not the runner itself.
if (process.env.NODE_TEST_CONTEXT) {
    afterEach((t) => {
        if (t.passed) return;
        writeSync(2, `stopped at the first failing test: ${t.fullName}\n${t.error?.cause ?? t.error}\n`);
        process.exit(1);
    });
}
