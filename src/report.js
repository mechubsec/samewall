// One report object, three forms. Every string in it may come from a config or a pull request and is hostile.

const VERDICTS = { same: ['SAME', 32], different: ['DIFFERENT', 31], 'cannot-tell': ["CAN'T TELL", 33] };
const PORT_NAMES = new Set(['tcp', 'udp', 'sctp']);
const ICMP_NAMES = new Set(['icmp', 'icmp6']);
const WIDTH = 80;
// A GitHub comment holds 65,536 characters.
const MARKDOWN_LIMIT = 60_000;
const VALUE_LIMIT = 2000;

/** Control, format (bidi, zero width), line separator and lone surrogate characters. */
const UNSAFE = /[\p{Cc}\p{Cf}\p{Cs}\u2028\u2029]/gu;

const hex = (char, digits) => char.charCodeAt(0).toString(16).padStart(digits, '0');

/**
 * Make a string printable on one line: unsafe characters become visible escapes.
 * @param {unknown} value
 * @returns {string}
 */
export const clean = (value) => String(value).replace(UNSAFE, (char) => {
  const code = char.codePointAt(0);
  if (code < 0x100) return `\\x${hex(char, 2)}`;
  return `\\u{${code.toString(16)}}`;
});

/**
 * [70,71,72,90] -> " (lines 70-72, 90)".
 * @param {number[]} [lines] @returns {string}
 */
export function lineList(lines) {
  if (!lines?.length) return '';
  const runs = [];
  for (const line of lines) {
    const last = runs.at(-1);
    if (last && line === last[1] + 1) last[1] = line;
    else runs.push([line, line]);
  }
  const text = runs.map(([low, high]) => (low === high ? `${low}` : `${low}-${high}`)).join(', ');
  return ` (${lines.length === 1 ? 'line' : 'lines'} ${text})`;
}

function examplePacket({ from, to, protocol, source, sourcePort, destination, destinationPort }) {
  const end = (address, port) => {
    if (!PORT_NAMES.has(protocol)) return address;
    return String(address).includes(':') ? `[${address}]:${port}` : `${address}:${port}`;
  };
  const icmp = ICMP_NAMES.has(protocol) ? ` type ${destinationPort >> 8} code ${destinationPort & 255}` : '';
  const route = `in ${from}${to ? `, out ${to}` : ''}`;
  return `${protocol} ${end(source, sourcePort)} -> ${end(destination, destinationPort)}${icmp}, ${route}`;
}

function differenceEntry(difference, index) {
  const { kind, cause, ipVersion, exact, truncated, count, unlikelySource, left, right } = difference;
  const list = (values) => `${exact ? '' : 'within '}${values.join(', ')}${truncated ? ', and more' : ''}`;
  const notes = [count > 1 ? `${count} cases` : '', unlikelySource ? 'unlikely source' : ''].filter(Boolean);
  const decided = ({ result, lines, ruleIndexes }) => {
    const rules = count > 1 && ruleIndexes?.length > 1 ? `${ruleIndexes.length} rules, for example: ` : '';
    return `${rules}${result}${lineList(lines)}`;
  };
  return {
    title: `${index + 1}. ${clean(kind).toUpperCase()}: ${clean(cause)}, IPv${Number(ipVersion)}${notes.length ? ` (${notes.join(', ')})` : ''}`,
    sentence: difference.text,
    rows: [
      ['from', difference.from.join(', ')],
      ['to', difference.to.join(', ')],
      ['sources', list(difference.sources)],
      ['destinations', list(difference.destinations)],
      ['services', list(difference.services)],
      ...(difference.when?.length ? [['when', difference.when.join(' and ')]] : []),
      ['example', examplePacket(difference.example)],
      ['old', decided(left)],
      ['new', decided(right)],
      ...(difference.why ?? []).map((why) => ['depends on', why]),
    ],
  };
}

/** What the text and Markdown forms both show, in reading order. */
function outline(report) {
  const sides = { left: 'old', right: 'new' };
  const side = ({ name, vendor, rules: all }) => {
    const rules = all.filter((rule) => !rule.builtIn);
    const not = rules.filter((rule) => rule.compared === false).length;
    const count = rules.length - not;
    return `${name || '(no name)'} (${vendor}, ${count} rule${count === 1 ? '' : 's'}${not ? `, ${not} more not compared` : ''})`;
  };
  const link = ({ left, right, how }) => {
    if (how === 'gone') return ['gone', `${left ?? right}, marked gone in the map`];
    if (!how) return ['not mapped', `${left ?? right}`];
    return [`by ${how}`, left === right ? `${left}` : `${left} = ${right}`];
  };
  const changed = Object.entries(sides).map(([key, word]) => [word, lineList(report.changedLines?.[key]).slice(2, -1)]).filter(([, lines]) => lines);
  const sections = [
    ['Cut short', report.cut ? [['-', 'Not every difference is listed: there are too many. Fix these and compare again.']] : []],
    ['Differences', report.differences.map(differenceEntry), true],
    ['Could not be settled', report.unsure.map(differenceEntry), true],
    ['Why it cannot be "same"', report.blockers.map((why) => ['-', why])],
    ['Assumptions', report.assumptions.map((assumption) => ['-', assumption])],
    ['Changed lines', changed],
    ['Not understood', report.notUnderstood.map((each) => [`${sides[each.side]} line ${Number(each.line)}`, each.text])],
    ['Links', report.links.map(link)],
    ['Not compared', report.notCompared.map((each) => [sides[each.side], `${each.what}${lineList(each.lines)}`])],
  ];
  // Where samewall can't tell, what it could not read is what to look at first.
  if (report.verdict === 'cannot-tell') sections.sort(([a], [b]) => (b === 'Not understood') - (a === 'Not understood'));
  return {
    verdict: VERDICTS[report.verdict],
    headline: report.headline,
    sides: [['old', side(report.left)], ['new', side(report.right)]],
    sections: sections.filter(([, entries]) => entries.length),
  };
}

/** Wrap already-clean text to the terminal width; a word too long for a line is split. */
function wrap(text, first, rest = ' '.repeat(first.length)) {
  const lines = [];
  let line = first;
  let empty = true;
  for (let word of text.split(' ')) {
    if (!empty && line.length + 1 + word.length > WIDTH) {
      lines.push(line);
      line = rest;
      empty = true;
    }
    if (!empty) line += ' ';
    while (line.length + word.length > WIDTH) {
      const room = WIDTH - line.length;
      lines.push(line + word.slice(0, room));
      word = word.slice(room);
      line = rest;
    }
    line += word;
    empty = false;
  }
  lines.push(line);
  return lines;
}

/**
 * The report for a terminal.
 * @param {object} report a Report from compare.js
 * @param {{color?: boolean}} [options]
 * @returns {string}
 */
export function toText(report, { color = false } = {}) {
  const { verdict: [word, hue], headline, sides, sections } = outline(report);
  const paint = (text, code) => (color ? `\u001b[${code}m${text}\u001b[0m` : text);
  const row = ([label, value], indent) => wrap(clean(value), `${indent}${label}: `, `${indent}    `);
  const lines = [paint(word, `1;${hue}`), ...wrap(clean(headline), ''), ...sides.flatMap((each) => row(each, ''))];
  for (const [title, entries, numbered] of sections) {
    lines.push('', paint(numbered ? `${title} (${entries.length})` : title, 1));
    for (const entry of entries) {
      if (!numbered) {
        lines.push(...(entry[0] === '-' ? wrap(clean(entry[1]), '  - ') : row(entry, '  ')));
        continue;
      }
      lines.push('', ...wrap(entry.title, ''), ...wrap(clean(entry.sentence), '   '), ...entry.rows.flatMap((each) => row(each, '   ')));
    }
  }
  // A CI runner reads "::name::" at the start of a line, and "##[" anywhere, as a command.
  return `${lines.join('\n')}\n`.replace(/^( *)::(?=.*::)/gm, '$1\\x3a:').replaceAll('##[', '#\\x23[');
}

/**
 * A code span: the one place where GitHub makes no links, mentions, HTML or emphasis.
 * The fence is longer than any run of backticks inside, so the text cannot close it.
 */
function code(value) {
  let text = clean(value);
  if (text.length > VALUE_LIMIT) text = `${text.slice(0, VALUE_LIMIT)}...`;
  const fence = '`'.repeat(Math.max(0, ...(text.match(/`+/g) ?? []).map((run) => run.length)) + 1);
  return `${fence} ${text} ${fence}`;
}

/**
 * The report for a job summary or a pull request comment.
 * @param {object} report a Report from compare.js
 * @returns {string}
 */
export function toMarkdown(report) {
  const { verdict: [word], headline, sides, sections } = outline(report);
  const row = ([label, value]) => (label === '-' ? `- ${code(value)}` : `- ${label}: ${code(value)}`);
  const lines = [`## samewall: ${word}`, '', code(headline), '', ...sides.map(row)];
  for (const [title, entries, numbered] of sections) {
    lines.push('', `### ${numbered ? `${title} (${entries.length})` : title}`, '');
    for (const entry of entries) {
      if (!numbered) lines.push(row(entry));
      else lines.push('', `#### ${code(entry.title)}`, '', code(entry.sentence), '', ...entry.rows.map(row));
    }
  }
  // Cut only between lines: half a code span would turn config text back into Markdown.
  let length = 0;
  const end = lines.findIndex((line) => (length += line.length + 1) > MARKDOWN_LIMIT);
  if (end >= 0) lines.splice(end, Infinity, '', '**Report cut short.** Run samewall on the two files to see all of it.');
  return `${lines.join('\n')}\n`;
}

/**
 * The report as JSON, with the characters JSON.stringify leaves raw escaped as well.
 * @param {object} report a Report from compare.js
 * @returns {string}
 */
export function toJson(report) {
  const json = JSON.stringify(report, null, 2);
  return `${json.replace(UNSAFE, (char) => (char === '\n' ? char : [...Array(char.length)].map((_, i) => `\\u${hex(char[i], 4)}`).join('')))}\n`;
}
