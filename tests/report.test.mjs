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

test('text: color only when asked for', () => {
  assert.ok(toText(fixture(), { color: true }).startsWith('\u001b[1;31mDIFFERENT\u001b[0m\n'));
});

test('text: ICMP shows type and code, ports without ports are left out', () => {
  const report = fixture();
  Object.assign(report.differences[0].example, { protocol: 'icmp', sourcePort: 0, destinationPort: 2048 });
  assert.ok(toText(report).includes('icmp 10.1.10.7 -> 198.51.100.53 type 8 code 0'));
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
