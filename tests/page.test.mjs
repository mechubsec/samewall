// Runs the built page script and its engine against a minimal stand-in for the DOM.
import test from 'node:test';
import assert from 'node:assert/strict';
import vm from 'node:vm';
import { build } from '../build.mjs';
import { partsOf } from './page-parts.mjs';

const { main: script, engineBlock } = partsOf(build());
const engine = JSON.parse(engineBlock);

class Element {
  constructor(tagName) {
    Object.assign(this, { tagName, children: [], attributes: {}, dataset: {}, listeners: {}, className: '', value: '', hidden: false, offsetTop: 0, text: '' });
  }
  get textContent() { return this.text + this.children.map((child) => child.textContent).join(''); }
  set textContent(value) { this.text = String(value); this.children = []; }
  append(...nodes) { this.children.push(...nodes); }
  replaceChildren(...nodes) { this.text = ''; this.children = nodes; }
  setAttribute(name, value) { this.attributes[name] = String(value); }
  addEventListener(type, listener) { (this.listeners[type] ??= []).push(listener); }
  fire(type, event = {}) { for (const listener of this.listeners[type] ?? []) listener({ target: this, preventDefault() {}, ...event }); }
  all() { return [this, ...this.children.flatMap((child) => child.all())]; }
  querySelectorAll(selector) {
    const matches = (node) => (selector.startsWith('.') ? node.className.split(' ').includes(selector.slice(1)) : node.tagName === selector);
    return this.all().slice(1).filter(matches);
  }
  querySelector(selector) { return this.querySelectorAll(selector)[0] ?? null; }
  focus() {}
  select() {}
  scrollIntoView() {}
}

function openPage() {
  const byId = new Map();
  const $ = (id) => {
    if (!byId.has(id)) byId.set(id, new Element(id));
    return byId.get(id);
  };
  $('engine').textContent = '"engine"';
  const posted = [];
  const revoked = [];
  const workers = [];
  const document = { getElementById: $, createElement: (tag) => new Element(tag), querySelectorAll: (selector) => [...byId.values()].flatMap((node) => node.querySelectorAll(selector)) };
  class Worker {
    constructor() { workers.push(this); }
    postMessage(data) { posted.push(data); }
    terminate() {}
  }
  vm.runInNewContext(script, { document, Worker, Blob: class {}, URL: { createObjectURL: () => `blob:${workers.length}`, revokeObjectURL: (url) => revoked.push(url) }, window: { addEventListener() {} }, navigator: {} });

  // Press Compare and hand the page what the real engine answers; `tweak` may alter a message first.
  const compare = (left, right, { context, tweak = () => {} } = {}) => {
    $('left-text').value = left;
    $('right-text').value = right;
    for (const side of ['left', 'right']) $(`${side}-context`).value = context ?? '';
    $('compare').fire('click');
    let failed = false;
    const self = {
      postMessage: (data) => {
        if (failed) return; // a real worker posts nothing after an error
        tweak(data);
        failed = data.type === 'error';
        workers.at(-1).onmessage({ data });
      },
    };
    vm.runInNewContext(engine, { self, performance });
    self.onmessage({ data: posted.at(-1) });
  };
  const bricks = (wall = 'wall') => $(wall).children.map((button) => ({ button, state: button.className.split(' ')[1], name: button.children[1].textContent }));
  const everything = () => [...byId.values()].flatMap((node) => node.all());
  return { $, compare, bricks, everything, revoked };
}

const asa = (outbound, inbound = ['access-list IN extended permit ip any any']) => [
  'ASA Version 9.16(1)', 'hostname x',
  'interface GigabitEthernet0/0', ' nameif outside', ' security-level 0', ' ip address 203.0.113.2 255.255.255.0',
  'interface GigabitEthernet0/1', ' nameif inside', ' security-level 100', ' ip address 10.0.0.1 255.255.255.0',
  ...inbound, ...outbound,
  ...(inbound.length ? ['access-group IN in interface inside'] : []), 'access-group OUT out interface outside', ': end',
].join('\n');
const OUT = ['access-list OUT extended permit tcp any any eq 80', 'access-list OUT extended permit tcp any any eq 443'];

// Two routing instances, one policy each.
const srx = (actionB, policiesB = ['pb']) => {
  const lines = [];
  for (const [i, address] of ['10.0.0.1/24', '10.0.1.1/24', '10.1.0.1/24', '10.1.1.1/24'].entries()) {
    lines.push(`set interfaces ge-0/0/${i} unit 0 family inet address ${address}`, `set security zones security-zone z${i} interfaces ge-0/0/${i}.0`);
  }
  for (const [instance, a, b] of [['A', 0, 1], ['B', 2, 3]]) {
    lines.push(`set routing-instances ${instance} instance-type virtual-router`, `set routing-instances ${instance} interface ge-0/0/${a}.0`, `set routing-instances ${instance} interface ge-0/0/${b}.0`);
  }
  for (const [name, a, b, action] of [['pa', 0, 1, 'permit'], ...policiesB.map((each) => [each, 2, 3, actionB])]) {
    const policy = `set security policies from-zone z${a} to-zone z${b} policy ${name}`;
    lines.push(`${policy} match source-address any`, `${policy} match destination-address any`, `${policy} match application any`, `${policy} then ${action}`);
  }
  return lines.join('\n');
};

for (const [label, inbound] of [['behind an inbound list', undefined], ['alone', []]]) {
  test(`an outbound ASA list ${label}: the line that was removed is "different"`, () => {
    const page = openPage();
    page.compare(asa(OUT, inbound), asa(OUT.slice(0, 1), inbound));
    const outbound = page.bricks().filter((brick) => brick.name.startsWith('OUT'));
    assert.equal(outbound.length, 2);
    // Line 2 is the one removed; line 1 is in a later list, so it is not cleared either.
    assert.deepEqual(outbound.map((brick) => brick.state), ['n', 'd']);
  });
}

test('a later-stage rule is "same" when the verdict is', () => {
  const page = openPage();
  page.compare(asa(OUT), asa(OUT));
  assert.deepEqual(page.bricks().map((brick) => brick.state), ['s', 's', 's']);
});

test('a rule that was not compared is not "same", is counted apart and is not quoted', () => {
  const page = openPage();
  page.compare(srx('permit'), srx('deny'), { context: 'A' });
  const [pa, pb] = page.bricks();
  assert.equal(pa.state, 's');
  assert.equal(pb.state, 'x');
  assert.match(page.$('tally').textContent, /^1 old rule: 1 same, 0 different, 0 can’t tell\. 1 more not compared\./);
  pb.button.fire('click');
  assert.match(page.$('detail').textContent, /outside the part that was compared/);
  assert.doesNotMatch(page.$('detail').textContent, /then permit|No difference/);
});

test('rules that were not compared fold away when they are the larger part', () => {
  const page = openPage();
  const policies = Array.from({ length: 9 }, (_, i) => `pb${i}`);
  page.compare(srx('permit', policies), srx('deny', policies), { context: 'A' });
  assert.deepEqual(page.bricks().map((brick) => brick.state), ['s']);
  assert.equal(page.$('outside').hidden, true);
  assert.equal(page.$('show-outside').textContent, 'Show 9 rules that were not compared');
  page.$('show-outside').fire('click');
  assert.equal(page.$('outside').hidden, false);
  assert.deepEqual(page.bricks('outside').map((brick) => brick.state), Array(9).fill('x'));
});

test('control and direction characters from a config or report are shown as escapes; tabs and raw values stay', () => {
  const page = openPage();
  const evil = 'dns\u202E\u001B';
  const tweak = (data) => {
    if (data.type !== 'report') return;
    const { report } = data;
    report.headline = evil;
    report.blockers = [evil];
    report.left.rules[0].name = evil;
    report.links[0].left = evil;
    report.links[0].right = evil;
  };
  page.compare(srx('permit').replace('set interfaces', `\t# ${evil}\nset interfaces`), srx('deny'), { context: 'A', tweak });
  const shown = () => page.everything().filter((node) => !node.tagName.endsWith('-text')).flatMap((node) => [node.text, ...Object.values(node.attributes)]).join(' ');
  assert.doesNotMatch(shown(), /[\u202E\u001B]/);
  assert.match(page.$('headline').textContent, /dns\\u\{202e\}\\x1b/);
  const option = page.everything().find((node) => node.tagName === 'option' && node.value.startsWith('link:'));
  assert.equal(option.value, `link:${evil}`);

  page.compare(srx('permit'), srx('deny'), { context: 'A', tweak: (data) => { if (data.type === 'read') Object.assign(data, { type: 'error', message: evil, contexts: [evil] }); } });
  assert.doesNotMatch(shown(), /[\u202E\u001B]/);
  assert.match(page.$('status').textContent, /dns\\u\{202e\}/);
});

test('a quoted line keeps its tabs and is cut when very long', () => {
  const page = openPage();
  const long = `set system host-name\t${'x'.repeat(5000)}`;
  page.compare(`${long}\n${srx('permit')}`, `${srx('deny')}`, { context: 'A', tweak: (data) => { if (data.type === 'report') data.report.left.rules[0].lines = [1]; } });
  page.bricks()[0].button.fire('click');
  const quoted = page.$('detail').querySelector('pre').textContent;
  assert.match(quoted, /host-name\tx/);
  assert.ok(quoted.length < 400, `${quoted.length} characters`);
});

test('the wall is one tab stop, moved by the arrow keys', () => {
  const page = openPage();
  page.compare(asa(OUT), asa(OUT));
  const stops = () => page.$('wall').children.map((button) => button.tabIndex);
  assert.deepEqual(stops(), [0, -1, -1]);
  page.$('wall').fire('keydown', { key: 'ArrowRight', target: page.$('wall').children[0] });
  assert.deepEqual(stops(), [-1, 0, -1]);
  page.$('wall').fire('keydown', { key: 'End', target: page.$('wall').children[1] });
  assert.deepEqual(stops(), [-1, -1, 0]);
});

test('a cut list of changed lines says "at least", and each worker address is released', () => {
  const page = openPage();
  const tweak = (data) => { if (data.type === 'report') data.report.changedLines = { left: Array.from({ length: 50 }, (_, i) => i + 1), right: [1, 2] }; };
  page.compare(asa(OUT), asa(OUT), { tweak });
  assert.match(page.$('changed').textContent, /and at least 38 more/);
  page.compare(asa(OUT), asa(OUT));
  assert.equal(page.revoked.length, 3); // the example at load, then these two
});

test('conditions that hold together are joined with "and"', () => {
  const page = openPage();
  const tweak = (data) => { if (data.type === 'report') data.report.differences[0].when = ['user a or user b applies', 'feed c does not apply']; };
  page.compare(asa(OUT), asa(OUT.slice(0, 1)), { tweak });
  assert.match(page.$('detail').textContent, /user a or user b applies and feed c does not apply/);
});

test('a short row of rules that were not compared stays in sight, and no compared rule reads as such', () => {
  const page = openPage();
  page.compare(srx('permit'), srx('deny'), { context: 'A', tweak: (data) => { if (data.type === 'report') for (const rule of data.report.left.rules) rule.compared = false; } });
  assert.equal(page.$('show-outside').hidden, true);
  assert.equal(page.bricks().length, 2);
  assert.match(page.$('tally').textContent, /^No old rule was compared: 2 not compared\./);
});

test('the rule the report names leads, and rules on one path are not called alternatives', () => {
  const page = openPage();
  page.compare(asa(OUT), asa(OUT.slice(0, 1)));
  assert.match(page.$('detail').querySelector('h3').textContent, /OUT line 2: different/);
  assert.match(page.$('blame').querySelector('button').textContent, /OUT line 2/);
  assert.doesNotMatch(page.$('detail').textContent, /one of 2 rules/);
});

// One virtual wire, all on one line: what the wire does by itself then has the same line as the rule.
const wire = (destination, { multicast = 'no', action = 'allow' } = {}) => {
  const list = (value) => `<member>${value}</member>`;
  const port = (name) => `<entry name="${name}"><virtual-wire/></entry>`;
  const zone = (name, port) => `<entry name="${name}"><network><virtual-wire>${list(port)}</virtual-wire></network></entry>`;
  return `<config><devices><entry name="localhost.localdomain"><network><interface><ethernet>${port('ethernet1/1')}${port('ethernet1/2')}</ethernet></interface><virtual-wire><entry name="w"><interface1>ethernet1/1</interface1><interface2>ethernet1/2</interface2><multicast-firewalling><enable>${multicast}</enable></multicast-firewalling></entry></virtual-wire></network><vsys><entry name="vsys1"><zone>${zone('out', 'ethernet1/1')}${zone('in', 'ethernet1/2')}</zone><rulebase><security><rules><entry name="dns"><from>${list('in')}</from><to>${list('out')}</to><source>${list('any')}</source><destination>${list(destination)}</destination><application>${list('any')}</application><service>${list('any')}</service><action>${action}</action></entry></rules></security></rulebase></entry></vsys></entry></devices></config>`;
};

test('what a virtual wire does by itself is no brick of the wall, unless a difference names it', () => {
  const page = openPage();
  page.compare(wire('192.0.2.53'), wire('192.0.2.54'));
  assert.deepEqual(page.bricks().map(({ name, state }) => [name, state]), [['dns', 'd']]);
  assert.match(page.$('tally').textContent, /^1 old rule: 0 same, 1 different/);
  assert.doesNotMatch(page.$('blame').textContent + page.$('detail').querySelector('h3').textContent, /multicast/);

  page.compare(wire('192.0.2.53'), wire('192.0.2.53', { multicast: 'yes' }));
  assert.deepEqual(page.bricks().map(({ name }) => name), ['dns']);
  assert.deepEqual(page.bricks('added').map(({ name, state }) => [name, state]), [['virtual wire w: multicast', 'd']]);
  assert.match(page.$('detail').querySelector('h3').textContent, /Built in: virtual wire w: multicast: different/);
  assert.match(page.$('tally').textContent, /^1 old rule: /);
});
