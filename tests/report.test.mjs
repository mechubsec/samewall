import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';

import { toJson, toMarkdown, toText } from '../src/report.js';

const fixture = () => JSON.parse(readFileSync(new URL('./fixtures/report.json', import.meta.url), 'utf8'));

const HOSTILE = '<img src=x>|@everyone [a](http://evil.example) ![i](x) `tick` ``two\n# head\u001b[31m\u009b\u202e';

/** A report with the hostile string in every place a config, map or file can reach. */
function hostileReport() {
  const report = fixture();
  report.headline = HOSTILE;
  report.left.name = HOSTILE;
  report.left.vendor = HOSTILE;
  report.links = [{ left: HOSTILE, right: null, how: 'gone' }];
  for (const each of [...report.differences, ...report.unsure]) {
    each.from = each.to = each.sources = each.destinations = each.services = [HOSTILE];
    each.text = HOSTILE;
    Object.assign(each.example, { from: HOSTILE, to: HOSTILE, source: HOSTILE, destination: HOSTILE, protocol: HOSTILE });
    each.left.result = each.right.result = HOSTILE;
    each.left.rule = HOSTILE;
  }
  report.unsure[0].why = [HOSTILE];
  report.assumptions = [HOSTILE];
  report.blockers = [HOSTILE];
  report.notUnderstood = [{ side: 'left', line: 1, text: HOSTILE }];
  report.notCompared = [{ side: 'right', what: HOSTILE, lines: [2] }];
  return report;
}

/** Drop CommonMark code spans, leaving only what Markdown would interpret. */
const outsideCode = (line) => line.replace(/(?<!`)(`+)(?!`).*?(?<!`)\1(?!`)/g, '');

test('text: verdict first, then differences, unsettled, not compared', () => {
  const text = toText(fixture());
  assert.equal(text.split('\n')[0], 'DIFFERENT');
  const at = (part) => {
    assert.ok(text.includes(part), part);
    return text.indexOf(part);
  };
  assert.ok(at('Differences (2)') < at('Could not be settled (1)'));
  assert.ok(at('Could not be settled (1)') < at('Not compared'));
  at('tcp 10.1.10.7:40000 -> 198.51.100.53:53');
  at('allowed by 2 users-dns (lines 70-78)');
  at('dropped, no rule matches');
  at('application vendor-updates (right only)');
  at('within 198.51.100.0/24');
  at('set some-new-option enable');
  assert.ok(!text.includes('\u001b'));
  for (const line of text.split('\n')) assert.ok(line.length <= 80, line);
});

test('text and markdown: "can\'t tell" shows "Not understood" before every other section', () => {
  const titles = (shown, pattern) => [...shown.matchAll(pattern)].map(([, title]) => title);
  const forms = [[toText, /^([A-Z][^:\n]*?)(?: \(\d+\))?$/gm], [toMarkdown, /^### (.*?)(?: \(\d+\))?$/gm]];
  const report = { ...fixture(), cut: true };
  for (const [form, pattern] of forms) {
    // The text form starts with the verdict, which is a title of its own shape.
    const sections = (verdict) => titles(form({ ...report, verdict }), pattern).filter((title) => title !== 'DIFFERENT' && title !== "CAN'T TELL");
    const usual = sections('different');
    assert.ok(usual.indexOf('Not understood') > 0, usual.join());
    assert.deepEqual(sections('cannot-tell'), ['Not understood', ...usual.filter((title) => title !== 'Not understood')]);
  }
});

test('text and markdown: a cut list and the changed lines are shown', () => {
  const report = { ...fixture(), cut: true, changedLines: { left: [3, 4], right: [9] } };
  for (const shown of [toText(report), toMarkdown(report)]) {
    assert.match(shown, /Not every difference is listed/);
    assert.match(shown, /Changed lines/);
    assert.match(shown, /old: (` )?lines 3-4/);
    assert.match(shown, /new: (` )?line 9/);
  }
  assert.ok(!toText(fixture()).includes('Not every'));
  assert.ok(!toText({ ...fixture(), changedLines: { left: [], right: [] } }).includes('Changed lines'));
});

test('text, markdown and JSON show when a difference applies', () => {
  const report = fixture();
  report.differences[0].when = ['application facebook-base', 'application facebook-chat'];
  assert.match(toText(report), /when: application facebook-base and application facebook-chat/);
  assert.match(toMarkdown(report), /- when: ` application facebook-base and application facebook-chat `/);
  assert.deepEqual(JSON.parse(toJson(report)).differences[0].when, report.differences[0].when);
  assert.ok(!toText(fixture()).includes('when:'));
});

test('text: color only when asked for', () => {
  assert.ok(toText(fixture(), { color: true }).startsWith('\u001b[1;31mDIFFERENT\u001b[0m\n'));
});

test('text: ICMP shows type and code, ports without ports are left out', () => {
  for (const [protocol, destinationPort, shown] of [
    ['icmp', 2048, 'icmp 10.1.10.7 -> 198.51.100.53 type 8 code 0,'],
    ['icmp6', 32768, 'icmp6 10.1.10.7 -> 198.51.100.53 type 128 code 0,'],
    ['47', 0, '47 10.1.10.7 -> 198.51.100.53,'],
  ]) {
    const report = fixture();
    Object.assign(report.differences[0].example, { protocol, sourcePort: 0, destinationPort });
    assert.ok(toText(report).replace(/\s+/g, ' ').includes(shown), shown);
  }
});

test('a difference that touches several rules says how many', () => {
  const report = fixture();
  Object.assign(report.differences[0], { count: 4 });
  report.differences[0].left.ruleIndexes = [0, 1, 3];
  report.differences[0].right.ruleIndexes = [];
  for (const output of [toText(report), toMarkdown(report)]) {
    assert.match(output, /old: (` )?3 rules, for example: allowed by 2 users-dns \(lines 70-78\)/);
    assert.match(output, /new: (` )?dropped, no rule matches/);
  }
});

test('text: no line can be read as a GitHub workflow command', () => {
  const report = fixture();
  report.headline = '::stop-commands::t';
  report.notUnderstood = [
    { side: 'left', line: 1, text: `${'x'.repeat(62)} ::stop-commands::t` },
    { side: 'left', line: 2, text: `${'x'.repeat(57)}::error::${'y'.repeat(90)}` },
    { side: 'left', line: 3, text: 'say ##[error]boom' },
  ];
  report.assumptions = [`${'x'.repeat(75)} ::add-mask::t`];
  for (const line of toText(report).split('\n')) {
    assert.doesNotMatch(line, /^\s*::[^:]*::/, line);
    assert.ok(!line.includes('##['), line);
  }
});

test('markdown: the headline is the third line, which the action reads', () => {
  assert.equal(toMarkdown(fixture()).split('\n')[2], `\` ${fixture().headline} \``);
});

test('text: hostile names are inert and stay within 80 columns', () => {
  const text = toText(hostileReport());
  assert.doesNotMatch(text, /[^\P{Cc}\n]|\p{Cf}/u);
  assert.ok(text.includes('\\x0a'));
  assert.ok(text.includes('\\x1b'));
  for (const line of text.split('\n')) {
    assert.ok(line.length <= 80, line);
    assert.ok(!line.startsWith('# head'));
  }
});

test('markdown: nothing from a config is interpreted', () => {
  const markdown = toMarkdown(hostileReport());
  assert.doesNotMatch(markdown, /[^\P{Cc}\n]|\p{Cf}/u);
  assert.ok(markdown.includes('@everyone'));
  for (const line of markdown.split('\n')) {
    const live = outsideCode(line);
    assert.doesNotMatch(live, /[<>|@`\[\]]|!\[|http|www\./, line);
    assert.doesNotMatch(line, /^\s*#+\s*head/);
  }
});

test('markdown: a huge report is cut between lines and says so', () => {
  const report = fixture();
  report.notUnderstood = Array.from({ length: 5000 }, (_, i) => ({ side: 'left', line: i, text: 'x'.repeat(2000) }));
  const markdown = toMarkdown(report);
  assert.ok(markdown.length < 62000);
  assert.ok(markdown.includes('Report cut short'));
  for (const line of markdown.split('\n')) assert.ok(!outsideCode(line).includes('`'), line);
});

test('json: same report back, with no raw control characters', () => {
  const report = hostileReport();
  const json = toJson(report);
  assert.equal(JSON.parse(json).schema, 1);
  assert.deepEqual(JSON.parse(json), report);
  assert.doesNotMatch(json, /[^\P{Cc}\n]|\p{Cf}/u);
});
