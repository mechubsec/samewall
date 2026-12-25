import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { delimiter, join } from 'node:path';
import { after, test } from 'node:test';

import { run } from '../bin/samewall.js';
import { ReaderError } from '../src/model.js';

const report = JSON.parse(readFileSync(new URL('./fixtures/report.json', import.meta.url), 'utf8'));
const root = mkdtempSync(join(tmpdir(), 'samewall-test-'));
after(() => rmSync(root, { recursive: true, force: true }));

/** Run the command line with fake files, reader and comparison. */
async function cli(argv, { verdict = 'different', files = {}, readConfig, compareFirewalls, isTTY = false, env = {} } = {}) {
  const output = { stdout: '', stderr: '' };
  const all = { 'a.conf': 'old config', 'b.conf': 'new config', ...files };
  const code = await run(argv, {
    readFile: (path) => {
      if (!(path in all)) throw Object.assign(new Error(`ENOENT: no such file, open '${path}'`), { code: 'ENOENT' });
      return all[path];
    },
    readConfig: readConfig ?? ((text, options) => ({ text, ...options })),
    compareFirewalls: compareFirewalls ?? (() => ({ ...report, verdict })),
    stdout: { isTTY, write: (text) => { output.stdout += text; } },
    stderr: { write: (text) => { output.stderr += text; } },
    env,
  });
  return { code, ...output };
}

function assertError({ code, stdout, stderr }, pattern) {
  assert.equal(code, 3);
  assert.equal(stdout, '');
  assert.match(stderr, /^samewall: [^\n\u001b]*\n$/);
  assert.match(stderr, pattern);
}

test('exit codes follow the verdict', async () => {
  for (const [verdict, expected] of [['same', 0], ['different', 1], ['cannot-tell', 2], ['nonsense', 3], ['__proto__', 3]]) {
    const { code } = await cli(['a.conf', 'b.conf', '--format', 'json'], { verdict });
    assert.equal(code, expected, verdict);
  }
});

test('formats', async () => {
  assert.equal(JSON.parse((await cli(['a.conf', 'b.conf', '--format', 'json'])).stdout).schema, 1);
  assert.ok((await cli(['a.conf', 'b.conf'])).stdout.startsWith('DIFFERENT\n'));
  assert.ok((await cli(['a.conf', 'b.conf', '--format=markdown'])).stdout.startsWith('## samewall: DIFFERENT\n'));
});

test('color only on a terminal without NO_COLOR', async () => {
  assert.ok((await cli(['a.conf', 'b.conf'], { isTTY: true })).stdout.includes('\u001b['));
  assert.ok(!(await cli(['a.conf', 'b.conf'], { isTTY: true, env: { NO_COLOR: '1' } })).stdout.includes('\u001b['));
});

test('options reach the reader and the comparison', async () => {
  const seen = [];
  await cli(['a.conf', 'b.conf', '--map', 'm.txt', '--left-context', 'one', '--right-context', 'two', '--max-nodes', '1000'], {
    files: { 'm.txt': 'wan2 = none\n' },
    readConfig: (text, options) => { seen.push([text, options.context]); return text; },
    compareFirewalls: (left, right, options) => { seen.push([left, right, options.mapText, options.maxNodes]); return report; },
  });
  assert.deepEqual(seen, [['old config', 'one'], ['new config', 'two'], ['old config', 'new config', 'wan2 = none\n', 1000]]);
});

test('errors give exit 3 and one clear line', async () => {
  assertError(await cli(['a.conf', 'missing.conf']), /missing\.conf/);
  assertError(await cli(['a.conf', 'b.conf'], { files: { 'b.conf': ' \r\n' } }), /b\.conf is empty/);
  assertError(await cli(['a.conf', 'b.conf', '--nope']), /--nope.*usage/i);
  assertError(await cli(['a.conf']), /usage/i);
  assertError(await cli(['a.conf', 'b.conf', 'c.conf']), /usage/i);
  assertError(await cli(['a.conf', 'b.conf', '--format', 'xml']), /format/);
  assertError(await cli(['a.conf', 'b.conf', '--format', 'constructor']), /format/);
  assertError(await cli(['a.conf', 'b.conf', '--max-nodes', 'lots']), /max-nodes/);
  assertError(await cli(['a.conf', 'b.conf', '--map', 'nomap']), /nomap/);
  assertError(await cli(['a.conf', 'b.conf'], { compareFirewalls: () => { throw new Error('too large\n\u001b[2J'); } }), /too large\\x0a\\x1b/);
});

test('a config with several contexts lists them', async () => {
  const readConfig = () => { throw new ReaderError('This config has several VDOMs.', ['root', 'dmz\u001b[31m']); };
  assertError(await cli(['a.conf', 'b.conf'], { readConfig }), /a\.conf: This config has several VDOMs\. Choose with --left-context: root, dmz\\x1b/);
});

test('the binary runs through a symlink and reports a missing file', () => {
  const link = join(root, 'samewall');
  symlinkSync(new URL('../bin/samewall.js', import.meta.url).pathname, link);
  const result = spawnSync(process.execPath, [link, join(root, 'no-such'), join(root, 'no-such')], { encoding: 'utf8' });
  assert.equal(result.status, 3);
  assert.match(result.stderr, /^samewall: .*no-such/);
});

// The action's shell script, run against a small local repository.

const action = readFileSync(new URL('../action.yml', import.meta.url), 'utf8');
const script = action.split(/^ {6}run: \|\n/m)[1].replace(/^ {8}/gm, '');

// Stands in for the command line: the first word of the new file picks the exit code.
const fake = `import { readFileSync } from 'node:fs';
const args = process.argv.slice(2);
const [oldFile, newFile] = args.slice(args.indexOf('--') + 1);
const map = args.find((arg) => arg.startsWith('--map='));
const text = readFileSync(newFile, 'utf8');
if (text.startsWith('crash')) throw new Error('boom');
if (text.startsWith('silent')) process.exit(0);
const code = { same: 0, different: 1, unsure: 2 }[text.split(/\\s/)[0]] ?? 3;
if (code === 3) console.error('samewall: cannot read this');
else console.log('REPORT old=' + readFileSync(oldFile, 'utf8').trim() + ' new=' + text.trim() + (map ? ' map=' + readFileSync(map.slice(6), 'utf8').trim() : ''));
process.exitCode = code;
`;

// Records each call; lists one existing comment when GH_EXISTING is set.
const fakeGh = `#!/usr/bin/env bash
printf '%s\\n' "$*" >> "$GH_LOG"
[ -z "\${GH_FAIL:-}" ] || exit 1
for arg in "$@"; do case "$arg" in body=@*) cat "\${arg#body=@}" >> "$GH_LOG" ;; esac; done
case "$*" in *--paginate*) [ -z "\${GH_EXISTING:-}" ] || echo "$GH_EXISTING" ;; esac
`;

const PATH_IN_REPO = '-n my configs/fire wall.conf';
let repos = 0;

/** Commit `base` then `head` as the config, and run the action script over them. null: no file. */
function runAction(base, head, env = {}, { symlinkHead = false, shallow = false } = {}) {
  const dir = join(root, `case${repos++}`);
  const repo = join(dir, 'repo');
  for (const each of ['repo/-n my configs', 'action/bin', 'tools']) mkdirSync(join(dir, each), { recursive: true });
  writeFileSync(join(dir, 'action/bin/samewall.js'), fake);
  writeFileSync(join(dir, 'action/package.json'), '{"type":"module"}');
  writeFileSync(join(dir, 'tools/gh'), fakeGh);
  chmodSync(join(dir, 'tools/gh'), 0o755);
  const git = (cwd, ...args) => execFileSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@example.com', '-c', 'commit.gpgsign=false', ...args], { cwd, encoding: 'utf8' }).trim();
  git(repo, 'init', '-q');
  const commit = (text, link) => {
    const file = join(repo, PATH_IN_REPO);
    rmSync(file, { force: true });
    if (link) symlinkSync(text, file);
    else if (text !== null) writeFileSync(file, `${text}\n`);
    writeFileSync(join(repo, 'map file'), 'mapped\n');
    git(repo, 'add', '-A');
    git(repo, 'commit', '-q', '--allow-empty', '-m', 'c');
    return git(repo, 'rev-parse', 'HEAD');
  };
  const baseSha = commit(base);
  const headSha = commit(head, symlinkHead);
  let cwd = repo;
  if (shallow) {
    cwd = join(dir, 'clone');
    git(dir, 'clone', '-q', '--depth=1', `file://${repo}`, cwd);
  }
  writeFileSync(join(dir, 'summary'), '');
  writeFileSync(join(dir, 'gh.log'), '');
  const result = spawnSync('bash', ['--noprofile', '--norc', '-eo', 'pipefail', '-c', script], {
    cwd,
    encoding: 'utf8',
    env: {
      PATH: `${join(dir, 'tools')}${delimiter}${process.env.PATH}`,
      HOME: dir,
      RUNNER_TEMP: dir,
      GITHUB_STEP_SUMMARY: join(dir, 'summary'),
      GITHUB_REPOSITORY: 'owner/repo',
      ACTION_PATH: join(dir, 'action'),
      INPUT_PATH: PATH_IN_REPO,
      INPUT_MAP: '',
      INPUT_COMMENT: 'false',
      INPUT_FAIL_ON: 'different',
      BASE_SHA: baseSha,
      HEAD_SHA: headSha,
      PR_NUMBER: '7',
      GH_LOG: join(dir, 'gh.log'),
      ...env,
    },
  });
  return { status: result.status, output: result.stdout + result.stderr, summary: readFileSync(join(dir, 'summary'), 'utf8'), gh: readFileSync(join(dir, 'gh.log'), 'utf8') };
}

test('action: compares base with head, paths with spaces and a leading dash', () => {
  const result = runAction('before', 'same after', { INPUT_MAP: 'map file' });
  assert.equal(result.status, 0, result.output);
  assert.match(result.summary, /REPORT old=before new=same after map=mapped/);
  assert.equal(result.gh, '');
});

test('action: fetches the base of a shallow checkout', () => {
  const result = runAction('before', 'same after', {}, { shallow: true });
  assert.equal(result.status, 0, result.output);
  assert.match(result.summary, /old=before/);
});

test('action: fail-on decides which verdicts fail', () => {
  const expected = { different: [0, 1, 0], 'cannot-tell': [0, 1, 1], never: [0, 0, 0] };
  for (const [failOn, statuses] of Object.entries(expected)) {
    const actual = ['same', 'different', 'unsure'].map((head) => runAction('x', head, { INPUT_FAIL_ON: failOn }).status);
    assert.deepEqual(actual, statuses, failOn);
  }
});

test('action: an error always fails, even with fail-on never', () => {
  for (const head of ['broken', 'crash', 'silent']) {
    const result = runAction('x', head, { INPUT_FAIL_ON: 'never' });
    assert.equal(result.status, 1, head);
    assert.match(result.summary, /could not compare/, head);
  }
  assert.equal(runAction('x', 'same', { INPUT_FAIL_ON: 'sometimes' }).status, 1);
  assert.equal(runAction('x', 'same', { BASE_SHA: '' }).status, 1);
  assert.equal(runAction('x', 'same', { BASE_SHA: '0'.repeat(40) }).status, 1);
  assert.equal(runAction('x', 'same', { INPUT_MAP: 'no map' }).status, 1);
});

test('action: a file missing at the base or the head passes with a note', () => {
  for (const [base, head] of [[null, 'different'], ['x', null]]) {
    const result = runAction(base, head);
    assert.equal(result.status, 0, result.output);
    assert.match(result.summary, /Nothing to compare/);
  }
});

test('action: a symlink in the pull request is not followed', () => {
  const result = runAction('x', '/etc/hostname', {}, { symlinkHead: true });
  assert.equal(result.status, 1);
  assert.match(result.summary, /not a regular file/);
});

test('action: the comment is created, then updated', () => {
  const created = runAction('x', 'different', { INPUT_COMMENT: 'true' });
  assert.equal(created.status, 1);
  assert.match(created.gh, /repos\/owner\/repo\/issues\/7\/comments -F body=@/);
  assert.match(created.gh, /^<!-- samewall:-n my configs\/fire wall\.conf -->$/m);
  const updated = runAction('x', 'same', { INPUT_COMMENT: 'true', GH_EXISTING: '42' });
  assert.match(updated.gh, /-X PATCH repos\/owner\/repo\/issues\/comments\/42 -F body=@/);
});

test('action: an error replaces an earlier comment, so no old verdict stays', () => {
  const result = runAction('x', 'broken', { INPUT_COMMENT: 'true', GH_EXISTING: '42' });
  assert.equal(result.status, 1);
  assert.match(result.gh, /PATCH/);
  assert.match(result.gh, /could not compare/);
});

test('action: no permission to comment is a warning', () => {
  const result = runAction('x', 'same', { INPUT_COMMENT: 'true', GH_FAIL: '1' });
  assert.equal(result.status, 0, result.output);
  assert.match(result.output, /::warning::/);
});

test('action: inputs reach the script only through env', () => {
  assert.ok(!script.includes('${{'));
  assert.match(action, /GH_TOKEN: \$\{\{ inputs\.comment == 'true' && github\.token \|\| '' \}\}/);
});
