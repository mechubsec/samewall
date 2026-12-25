// The page. Everything from a config or a report reaches the DOM through textContent; nothing is stored or sent.
import { EXAMPLE_LEFT, EXAMPLE_RIGHT } from './example.js';

const $ = (id) => document.getElementById(id);
const SIDES = ['left', 'right'];
const VENDORS = { srx: 'Juniper SRX', fortigate: 'FortiGate', panos: 'PAN-OS', asa: 'Cisco ASA' };
const VERDICTS = { same: ['=', 'Same'], different: ['≠', 'Different'], 'cannot-tell': ['?', 'Can’t tell'] };
const KINDS = { opened: 'now allowed', closed: 'now blocked', changed: 'handled differently' };
const WORDS = { d: ['≠', 'different'], q: ['?', 'can’t tell'], s: ['=', 'same'] };
const QUOTE_LIMIT = 40;

const state = { worker: null, map: new Map(), texts: { left: [], right: [] }, report: null, markdown: '', refocus: undefined };

function element(tag, text = '', className = '') {
  const node = document.createElement(tag);
  node.textContent = text;
  if (className) node.className = className;
  return node;
}

function group(tag, className, ...children) {
  const node = element(tag, '', className);
  node.append(...children.filter(Boolean));
  return node;
}

const say = (text) => { $('status').textContent = text; };

// ---- running ----

function stopWorker() {
  state.worker?.terminate();
  state.worker = null;
  $('stop').disabled = true;
}

// Any change to the input removes the old answer: a verdict must never sit next to text it was not computed from.
function forget(message) {
  stopWorker();
  state.report = null;
  state.markdown = '';
  $('result').hidden = true;
  $('copy').disabled = true;
  $('copy-text').hidden = true;
  say(message);
}

function changed(side) {
  forget('The configs changed. Press Compare.');
  state.map.clear();
  $(`${side}-info`).textContent = '';
  $(`${side}-context-row`).hidden = true;
  $(`${side}-context`).replaceChildren();
}

function compare() {
  forget('Comparing…');
  const request = { mapText: [...state.map].map(([left, right]) => `${left} = ${right ?? 'none'}`).join('\n') };
  for (const side of SIDES) {
    const text = $(`${side}-text`).value;
    state.texts[side] = text.split(/\r?\n/);
    request[side] = { text, context: $(`${side}-context`).value || undefined };
    $(`${side}-info`).textContent = '';
    $(`${side}-info`).className = 'info';
  }
  const source = JSON.parse($('engine').textContent);
  const url = URL.createObjectURL(new Blob([source], { type: 'text/javascript' }));
  try {
    state.worker = new Worker(url);
  } catch (error) {
    say(`This browser did not start the comparison: ${error.message}`);
    return;
  }
  state.worker.onmessage = ({ data }) => receive(data);
  state.worker.onerror = (event) => {
    stopWorker();
    say(`The comparison stopped with an error: ${event.message || 'the worker did not start'}`);
  };
  state.worker.postMessage(request);
  $('stop').disabled = false;
}

function receive(data) {
  if (data.type === 'read') {
    $(`${data.side}-info`).textContent = `${VENDORS[data.vendor] ?? data.vendor}, ${data.rules} ${data.rules === 1 ? 'rule' : 'rules'}`;
    return;
  }
  if (data.type === 'progress') {
    if (data.text) say(`Comparing… ${data.text}`);
    return;
  }
  stopWorker();
  if (data.type === 'error') {
    failed(data);
    return;
  }
  state.report = data.report;
  state.markdown = data.markdown;
  $('copy').disabled = false;
  show(data.report);
}

function failed({ side, message, contexts }) {
  if (!side) {
    say(`No answer. ${message}`);
    return;
  }
  const which = side === 'left' ? 'old' : 'new';
  $(`${side}-info`).textContent = message;
  $(`${side}-info`).className = 'info error';
  if (contexts.length) {
    const prompt = element('option', 'Choose one…');
    prompt.value = '';
    $(`${side}-context`).replaceChildren(prompt, ...contexts.map((name) => {
      const option = element('option', name);
      option.value = name;
      return option;
    }));
    $(`${side}-context-row`).hidden = false;
  }
  say(`No answer. The ${which} config: ${message}`);
}

// ---- the answer ----

function show(report) {
  const [sign, word] = VERDICTS[report.verdict] ?? VERDICTS['cannot-tell'];
  $('verdict').className = `verdict ${report.verdict}`;
  $('verdict-sign').textContent = sign;
  $('verdict-word').textContent = word;
  $('headline').textContent = report.headline;
  showLinks(report);
  showWall(report);
  showRest(report);
  $('result').hidden = false;
  // A changed pairing reruns the comparison; put the keyboard back on the same picker, now that it is visible again.
  [...$('links').querySelectorAll('select')].find((picker) => picker.dataset.left === state.refocus)?.focus();
  state.refocus = undefined;
  say(`Done. ${word}. ${report.headline}`);
}

function showLinks(report) {
  const rightNames = report.links.map((row) => row.right).filter(Boolean);
  const how = { map: 'your choice', name: 'same name', subnet: 'same subnet', gone: 'gone on purpose' };
  $('links').replaceChildren(...report.links.map((row) => {
    const note = row.how === null ? '? not paired' : how[row.how] ?? row.how;
    const noteCell = element('td', note, row.how === null ? 'how unpaired' : 'how');
    if (row.left === null) return group('tr', '', element('td', 'not in the old config', 'muted'), element('td', row.right), noteCell);
    const picker = element('select');
    picker.setAttribute('aria-label', `New link for old link ${row.left}`);
    const choices = [...(row.how === null ? [['', 'not paired']] : []), ...rightNames.map((name) => [name, name]), [null, 'none, gone on purpose']];
    for (const [value, label] of choices) {
      const option = element('option', label);
      option.value = value === null ? 'gone:' : `link:${value}`;
      option.selected = row.how === null ? value === '' : value === row.right;
      picker.append(option);
    }
    picker.addEventListener('change', () => {
      const name = picker.value.slice('link:'.length);
      if (picker.value === 'gone:') state.map.set(row.left, null);
      else if (name) state.map.set(row.left, name);
      else state.map.delete(row.left);
      state.refocus = row.left;
      compare();
    });
    picker.dataset.left = row.left;
    return group('tr', '', element('th', row.left), group('td', '', picker), noteCell);
  }));
}

// Which rule of one side an item names, as an index into that side's list, or -1.
function ruleOf(rules, decided) {
  if (decided.rule === null) return -1;
  const exact = rules.findIndex((rule) => rule.name === decided.rule && rule.lines[0] === decided.lines[0]);
  return exact >= 0 ? exact : rules.findIndex((rule) => rule.name === decided.rule);
}

// One brick per old rule, then one per new rule (or "no rule") for items that no old rule decided.
function bricksOf(report) {
  const bricks = report.left.rules.map((rule) => ({ rule, side: 'left', items: [] }));
  const extra = new Map();
  const items = [...report.differences.map((item) => ({ item, sure: true })), ...report.unsure.map((item) => ({ item, sure: false }))];
  for (const entry of items) {
    const old = ruleOf(report.left.rules, entry.item.left);
    if (old >= 0) {
      bricks[old].items.push(entry);
      continue;
    }
    const added = ruleOf(report.right.rules, entry.item.right);
    if (!extra.has(added)) extra.set(added, { rule: added >= 0 ? report.right.rules[added] : null, side: 'right', items: [] });
    extra.get(added).items.push(entry);
  }
  // A brick may only say "=" when the report leaves no room for that rule to be affected.
  let doubt = '';
  if (items.some(({ item }) => item.count > 1)) doubt = 'A difference stands for several rules and names only one of them, so this rule cannot be cleared.';
  if (items.some(({ item }) => item.truncated)) doubt = 'The list of differences was cut short, so this rule cannot be cleared.';
  if (report.links.some((row) => row.how === null)) doubt = 'A link is not paired, so this rule cannot be cleared.';
  if (report.verdict !== 'same' && !items.length) doubt = 'The result as a whole is not "same". See the reasons below.';
  for (const brick of [...bricks, ...extra.values()]) {
    if (brick.items.some((entry) => entry.sure)) brick.state = 'd';
    else if (brick.items.length || doubt) brick.state = 'q';
    else brick.state = 's';
    brick.doubt = brick.items.length ? '' : doubt;
  }
  return { old: bricks, added: [...extra.values()] };
}

function showWall(report) {
  const { old, added } = bricksOf(report);
  const all = [...old, ...added];
  const draw = (brick) => {
    const [sign, word] = WORDS[brick.state];
    const button = element('button', '', `brick ${brick.state}`);
    button.type = 'button';
    button.setAttribute('aria-pressed', 'false');
    const mark = element('span', sign, 'sign');
    mark.setAttribute('aria-hidden', 'true');
    button.append(mark, element('span', brick.rule?.name ?? 'no rule'), element('span', `, ${word}`, 'hidden-text'));
    button.addEventListener('click', () => {
      select(button, brick);
      say(`Showing ${brick.rule?.name ?? 'no rule'}, ${word}. Details follow the wall.`);
    });
    brick.button = button;
    return button;
  };
  $('wall').replaceChildren(...old.map(draw));
  $('added').replaceChildren(...added.map(draw));
  $('added-block').hidden = !added.length;
  const count = (letter) => old.filter((brick) => brick.state === letter).length;
  $('tally').textContent = `${old.length} old rules: ${count('s')} same, ${count('d')} different, ${count('q')} can’t tell.`;
  const first = all.find((brick) => brick.state === 'd') ?? all.find((brick) => brick.state === 'q') ?? all[0];
  if (first) select(first.button, first);
  else $('detail').replaceChildren();
}

function quote(side, lines) {
  if (!lines.length) return null;
  const shown = lines.slice(0, QUOTE_LIMIT).map((number) => `${String(number).padStart(4)}  ${state.texts[side][number - 1] ?? ''}`);
  if (lines.length > QUOTE_LIMIT) shown.push(`      … ${lines.length - QUOTE_LIMIT} more lines`);
  const block = element('pre', shown.join('\n'));
  block.tabIndex = 0;
  block.setAttribute('aria-label', `Lines from the ${side === 'left' ? 'old' : 'new'} config`);
  return block;
}

function sideBlock(title, side, decided) {
  return group('div', 'side', element('h4', title), element('p', decided.result, 'result-line'), quote(side, decided.lines));
}

function itemBlock({ item, sure }) {
  const kind = KINDS[item.kind] ?? item.kind;
  const tag = element('p', sure ? `≠ ${kind[0].toUpperCase()}${kind.slice(1)}` : `? Can’t tell. It may be ${kind}`, `tag ${sure ? 'd' : 'q'}`);
  const facts = element('dl');
  const { example } = item;
  const rows = [
    ['From', `${item.sources.join(', ')} on ${item.from.join(', ')}`],
    ['To', `${item.destinations.join(', ')} on ${item.to.join(', ')}`],
    ['Service', item.services.join(', ')],
    ['Example packet', `${example.protocol} from ${example.source} port ${example.sourcePort} to ${example.destination} port ${example.destinationPort}, in on ${example.from}, out on ${example.to}`],
    ['Depends on', (item.why ?? []).join(', ')],
  ];
  for (const [name, value] of rows) if (value) facts.append(element('dt', name), element('dd', value));
  const notes = [
    !item.exact && 'The lists above are wider than the real set. The example packet is exact.',
    item.truncated && 'The list of differences was cut short here.',
    item.count > 1 && `This stands for ${item.count} cases with the same cause.`,
    item.unlikelySource && 'Unlikely source: the routes place these addresses behind another link.',
  ].filter(Boolean);
  return group('article', 'item', tag, element('p', item.text, 'sentence'), facts,
    ...notes.map((note) => element('p', note, 'muted')),
    group('div', 'sides', sideBlock('Old firewall', 'left', item.left), sideBlock('New firewall', 'right', item.right)));
}

function select(button, brick) {
  for (const other of document.querySelectorAll('.brick')) other.setAttribute('aria-pressed', String(other === button));
  const [sign, word] = WORDS[brick.state];
  const where = brick.side === 'left' ? 'Old rule' : 'New rule';
  const title = element('h3', `${sign} ${brick.rule ? `${where} ${brick.rule.name}` : 'Not tied to a rule'}: ${word}`);
  const body = brick.items.map(itemBlock);
  if (!body.length) {
    body.push(element('p', brick.doubt || 'No difference was found for the traffic this rule decides.'));
    if (brick.rule) body.push(quote(brick.side, brick.rule.lines));
  }
  $('detail').replaceChildren(title, ...body.filter(Boolean));
}

function showRest(report) {
  const side = (name) => (name === 'left' ? 'old' : 'new');
  const fill = (id, lines) => {
    $(id).replaceChildren(...lines.map((line) => element('li', line)));
    $(`${id}-block`).hidden = !lines.length;
  };
  fill('unsure', report.unsure.map((item) => item.text));
  fill('blockers', report.blockers);
  fill('assumptions', report.assumptions);
  fill('unread', report.notUnderstood.map((each) => `${side(each.side)} config, line ${each.line}: ${each.text}`));
  fill('skipped', report.notCompared.map((each) => `${side(each.side)} config: ${each.what}${each.lines.length ? ` (line ${each.lines.join(', ')})` : ''}`));
  $('checked').textContent = `${report.checked} single packets were also worked out one by one, to check the answer.`;
}

// ---- controls ----

async function load(side, file) {
  if (!file) return;
  try {
    $(`${side}-text`).value = await file.text();
    changed(side);
  } catch {
    say('That file could not be read.');
  }
}

function loadExample() {
  for (const side of SIDES) changed(side);
  $('left-text').value = EXAMPLE_LEFT;
  $('right-text').value = EXAMPLE_RIGHT;
  compare();
}

for (const side of SIDES) {
  const area = $(`${side}-text`);
  area.addEventListener('input', () => changed(side));
  area.addEventListener('dragover', (event) => event.preventDefault());
  area.addEventListener('drop', (event) => {
    if (!event.dataTransfer.files.length) return;
    event.preventDefault();
    load(side, event.dataTransfer.files[0]);
  });
  $(`${side}-file`).addEventListener('change', (event) => {
    load(side, event.target.files[0]);
    event.target.value = '';
  });
  $(`${side}-context`).addEventListener('change', compare);
}

$('compare').addEventListener('click', compare);
$('stop').addEventListener('click', () => {
  forget('Stopped. There is no answer.');
  $('compare').focus();
});
$('swap').addEventListener('click', () => {
  const hadAnswer = Boolean(state.report || state.worker);
  const [left, right] = SIDES.map((side) => ({ text: $(`${side}-text`).value, options: [...$(`${side}-context`).children], context: $(`${side}-context`).value, hidden: $(`${side}-context-row`).hidden }));
  for (const [side, from] of [['left', right], ['right', left]]) {
    changed(side);
    $(`${side}-text`).value = from.text;
    $(`${side}-context`).replaceChildren(...from.options);
    $(`${side}-context`).value = from.context;
    $(`${side}-context-row`).hidden = from.hidden;
  }
  if (hadAnswer) compare();
  else say('Swapped.');
});
$('example').addEventListener('click', loadExample);
$('copy').addEventListener('click', async () => {
  try {
    await navigator.clipboard.writeText(state.markdown);
    say('Report copied as Markdown.');
  } catch {
    $('copy-text').value = state.markdown;
    $('copy-text').hidden = false;
    $('copy-text').select();
    say('The browser did not allow copying. The report is selected below: copy it by hand.');
  }
});

loadExample();
