#!/usr/bin/env node
import { readFileSync, realpathSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';

import { clean, toJson, toMarkdown, toText } from '../src/report.js';

const USAGE = 'usage: samewall old.conf new.conf [--map links.txt] [--left-context NAME] [--right-context NAME] [--format text|json|markdown] [--max-nodes N]';
const EXIT_CODES = { same: 0, different: 1, 'cannot-tell': 2 };
const ERROR = 3;

const OPTIONS = {
  map: { type: 'string' },
  'left-context': { type: 'string' },
  'right-context': { type: 'string' },
  format: { type: 'string', default: 'text' },
  'max-nodes': { type: 'string' },
};

/**
 * The command line. Writes one report or one error line, and returns the exit code.
 * @param {string[]} argv arguments after the program name
 * @param {object} [dependencies] replaced in tests
 * @returns {Promise<number>}
 */
export async function run(argv, {
  readFile = (path) => readFileSync(path, 'utf8'),
  readConfig,
  compareFirewalls,
  stdout = process.stdout,
  stderr = process.stderr,
  env = process.env,
} = {}) {
  try {
    let parsed;
    try {
      parsed = parseArgs({ args: argv, options: OPTIONS, allowPositionals: true });
    } catch (error) {
      throw new Error(`${error.message.split('. ')[0]}; ${USAGE}`);
    }
    const { values, positionals } = parsed;
    if (positionals.length !== 2) throw new Error(USAGE);
    const formats = { text: toText, json: toJson, markdown: toMarkdown };
    if (!Object.hasOwn(formats, values.format)) throw new Error(`--format must be text, json or markdown, not ${values.format}`);
    const maxNodes = values['max-nodes'] === undefined ? undefined : Number(values['max-nodes']);
    if (maxNodes !== undefined && !(Number.isSafeInteger(maxNodes) && maxNodes > 0)) throw new Error('--max-nodes must be a positive whole number');

    const load = (path) => {
      const text = readFile(path);
      // An empty file must never become an empty firewall that compares as "same".
      if (!text.trim()) throw new Error(`${path} is empty`);
      return text;
    };
    const texts = positionals.map(load);
    const mapText = values.map === undefined ? '' : readFile(values.map);

    const read = readConfig ?? (await import('../src/readers/index.js')).readConfig;
    const compare = compareFirewalls ?? (await import('../src/compare.js')).compareFirewalls;
    const firewalls = ['left', 'right'].map((side, i) => {
      try {
        return read(texts[i], { context: values[`${side}-context`] });
      } catch (error) {
        const choices = error.contexts?.length ? ` Choose with --${side}-context: ${error.contexts.join(', ')}` : '';
        throw new Error(`${positionals[i]}: ${error.message}${choices}`);
      }
    });
    const report = await compare(...firewalls, {
      mapText,
      maxNodes,
      texts: { left: texts[0], right: texts[1] },
      contexts: Boolean(values['left-context'] || values['right-context']),
    });
    if (!Object.hasOwn(EXIT_CODES, report.verdict)) throw new Error('internal error, the comparison gave no verdict');
    stdout.write(formats[values.format](report, { color: Boolean(stdout.isTTY) && !env.NO_COLOR }));
    return EXIT_CODES[report.verdict];
  } catch (error) {
    stderr.write(`samewall: ${clean(error?.message ?? error)}\n`);
    return ERROR;
  }
}

// realpath: npm and npx start this through a symlink.
if (process.argv[1] && realpathSync(process.argv[1]) === fileURLToPath(import.meta.url)) {
  // A closed pipe (| head) must not turn into Node's exit code 1, which means "different".
  process.stdout.on('error', () => {});
  process.exitCode = await run(process.argv.slice(2));
}
