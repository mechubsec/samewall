# samewall design

Date: 24 December 2026. Status: built and released as v0.1.0.

## What it is

samewall reads two firewall configs and answers one question: do they treat every packet the same?

The answer is one of three:

- **Same.** No packet is treated differently.
- **Different.** Here are the packets that differ, the rule on each side, and an example packet.
- **Can't tell.** Here is what it could not judge, and why.

It compares all possible packets, not a sample. It is for anyone who replaces a firewall or changes one.

## Why

A firewall migration usually ends with a report of what was converted. That does not say whether the new firewall behaves like the old one.
On 24 December 2026 a rough version compared a synthetic FortiGate config with the output of firewallintentconverter.
Three of 18 rules had lost DNS over TCP, and nothing had reported it.

## Decided by the owner

- The name is `samewall`. The repo is `mechubsec/samewall`. The folder is `~/Projects/samewall`.
- It carries the mechub brand.
- It is built with subagents in one session of about one to two hours.

Everything else below is the designer's call unless it says otherwise.

## Goals

1. Give an exact answer for four platforms, in any combination: Juniper SRX, FortiGate, PAN-OS and Cisco ASA.
2. Never say "same" when part of a config was not understood.
3. Explain each difference so that an engineer can act on it: who, to where, which service, which rule and line on each side.
4. Run in three places from one engine: an offline web page, a command line tool, and a GitHub check.

## Not in version 1

Each report lists the first nine under "Not compared", when they apply.

- Traffic to the firewall itself (management access, host-inbound, local-in).
- Inspection: IPS, antivirus, URL filtering profiles, FortiGate application control, TLS decryption, screens and DoS settings.
  The report names each rule that has a profile on one side only.
- Reverse-path (anti-spoofing) checks.
- Proxy ARP. When NAT uses an address that is in a connected subnet but is not the interface's own, the report names it, because a missing proxy ARP breaks inbound NAT.
- Routes learned by a protocol.
- Traffic that enters and leaves by the same interface.
- Which traffic an IPsec tunnel encrypts (selectors, crypto maps). Tunnel interfaces are ordinary links.
- Logging, QoS, HA state and timeouts.
- Reply packets and anything after the first packet of a session.
- Panorama and FortiManager templates. The input is the config of one device.
- FortiGate policy-based NGFW mode. The reader refuses it.
- Converting, fixing or pushing a config.

## Must never happen

- "Same" when it is not true. This is the failure that matters most. When in doubt, the answer is "can't tell".
- A statement skipped without being listed.
- A config leaving the machine. There are no network calls and nothing is saved.
- A model deciding any part of the answer. No AI is involved at run time.

## What "same" means

A **packet** is the first packet of a new session. It has an ingress link, IP version, protocol, source, source port, destination and destination port.
ICMP and ICMPv6 use type and code in place of the destination port. Protocols without ports have both ports set to zero.

A **link** is a logical interface: a port, VLAN interface, aggregate or tunnel. Links are compared, not zones.
Two vendors rarely draw zones the same way, and a rule that grew because zones were merged is a difference worth finding.

An **outcome** is one of:

- dropped;
- delivered to the firewall itself, when the destination is one of its own addresses and no NAT rule applies;
- forwarded, with the egress link, next hop, translated destination and port, and translated source.

Two firewalls are the same when each packet has the same outcome on both, for all links in the link map.

### Conditions

Some match conditions cannot be decided from a packet header: App-ID, users, FQDN addresses, feeds, geography, schedules and URL categories.
Each one becomes a **condition**: a yes/no variable with a name, such as `dst fqdn updates.example.com`.
If both sides use the same variable, two configs that both allow `app ssl` still compare as the same.

A variable is shared only when it means the same thing on both sides:

| Condition | Same vendor | Different vendors |
|---|---|---|
| FQDN address | shared by name | shared by name, as an assumption |
| Application | shared by name | shared through `src/app-names.js`, as an assumption |
| Schedule | shared if the content is the same | shared if the content is the same |
| User, group, geography, feed, URL category | shared if the name and definition are the same | never shared |

- Sharing across vendors is an **assumption**, because two products may not recognize an application in the same way. The report lists each one.
- Two objects that the config defines are compared by content, never by name.
- A destination condition also records whether the rule sees the original or the translated address. The two are the same variable only for packets that no destination NAT rule changes.
- `src/app-names.js` is copied from firewallintentconverter's `app-mappings.json`, keeping entries with confidence 1 only.

### Statements the reader does not know

A reader sorts each statement in a rule into one of three groups:

1. **Used**, or in the table of statements with no effect on the outcome.
2. **Can only narrow the rule**, from a second table. It becomes a condition on the match.
3. **Everything else.** The rule is marked `unread`. It may match any packet and may permit or drop it, so each packet that reaches it is "can't tell".

An unread statement belongs to one side only, so it never cancels out. There is one exception, which keeps a before-and-after check of one device useful.
Both configs must be from the same vendor. The same text must sit in the same place in the same rule. Everything it names must have the same definition text on both sides, followed all the way down.

With `D` as the set where the outcomes differ, over packets and conditions:

| Answer | Rule |
|---|---|
| Different | the packets that are in `D` whatever the conditions are |
| Different, when … | the packets that are in `D` when exactly one shared real condition is true and the other real ones are false |
| Can't tell | all other packets that are in `D` for some values of the conditions |
| Same | `D` is empty |

A **real** condition is true for some traffic and false for other traffic, independent of the others: an application, user or group, FQDN address, geography, feed, URL category, or a
recurring schedule that is neither empty nor always. A condition that stands for something samewall does not know, such as an unread statement or a vendor default, is never real.
All other conditions, the ones that are not real or not shared, must make no difference: the packet is in `D` whether they are true or false. "When" can also name a condition that must be false.
The report names the condition: "Hosts in 10.1.10.0/24 can no longer reach any address on outside by tcp 443, when the application is facebook-base."
"Different, when …" counts as "different" in the overall verdict. A difference that needs two real conditions at once stays "can't tell".

Treating conditions as independent can turn "same" into "can't tell". It can never do the reverse.

### Overall verdict

- **different** if any packet is "different". The report also counts what it can't tell.
- **cannot-tell** if nothing is "different", but at least one of these is true:
  - some packets are "can't tell";
  - an enabled link with an address or a zone is not mapped, whether or not a rule names it;
  - a statement outside any rule was not understood, in a section that affects the outcome;
  - the result rests on an assumption across vendors. The headline is then "Same, if these assumptions hold".
- **same** otherwise. The report says "same for the traffic compared" and lists what was not compared.

## How it works

```
config text -> reader -> model -> outcome sets \
                                                compare -> report -> page, CLI, GitHub check
config text -> reader -> model -> outcome sets /
```

### Set engine (`src/sets.js`)

Packet sets are binary decision diagrams (BDDs), written in plain JavaScript over typed arrays, with no dependencies.
Two equal sets always have the same node number, so "same" is an integer comparison.

A throwaway test compared two sets of 1,000 random rules on one link pair in 3.3 seconds, using 9.7 million nodes.

- Variable order: protocol, destination port, destination, source, source port, then conditions. The builder may change this if measurements say so.
- IPv4 and IPv6 are compared in separate runs, with 32-bit and 128-bit address fields.
- Storage starts small and grows. Past a limit (default 16 million nodes) it stops with "too large to compare". It never returns a verdict from a partial result.
- Needed operations: and, or, difference, range, prefix, fix some bits to a value, "for some", "for all", pick one packet, and list a set as ranges for one field.

### Model (`src/model.js`)

Each reader returns this shape. It is the contract between the parts, so it is fixed before the readers are written.
`src/model.js` holds the JSDoc types and a `checkModel()` that rejects a malformed model.

```
Firewall
  vendor        'srx' | 'fortigate' | 'panos' | 'asa'
  name          hostname, or ''
  links         [Link]
  routes        [{ family, prefix, out: linkName | 'drop', nextHop, preference, lines }]
  learnsRoutes  { yes: boolean, why }        BGP, OSPF, RIP, IS-IS or a DHCP default
  steersTraffic { yes: boolean, why, lines } SD-WAN or policy routing, which override the route table
  dnat          [DestinationRule]            first match wins
  stages        [{ rules: [Rule], otherwise: [{ in, out, action }] }]   a packet must pass every stage
  snat          [SourceRule]                 first match wins
  notUnderstood [{ line, text, scope: 'rule' | 'nat' | 'links' | 'routes' | 'policy' }]
  notCompared   [{ what, lines }]
Link             { name, zone, kind: 'port' | 'tunnel', addresses: [prefix], enabled, lines }
Rule             { name, lines, in: [linkName] | 'any', out: [linkName] | 'any', match: Match,
                   action: 'permit' | 'drop', snat: SourceTranslation | null, unread: [{ line, text }] }
Match            { source: Addresses, destination: Addresses,
                   destinationView: 'original' | 'translated',
                   dnat: 'either' | 'none' | [dnat rule names],
                   services: Services, conditions: [[Condition]] }   each inner list is OR, the lists are AND
Addresses        { ranges: [{ family, low, high }], conditions: [Condition], negated: boolean }
Services         { terms: [{ protocol, sourcePorts, destinationPorts, icmp }], conditions: [Condition], negated: boolean }
Condition        { key, label, shared: boolean, lines }
DestinationRule  { name, lines, in, originalOut: [linkName] | 'any', match, map: [Piece], ports: [Piece],
                   forcesOut: linkName | null }
SourceRule       { name, lines, in, out, outView: 'final' | 'original', match, to: SourceTranslation }
SourceTranslation{ kind: 'none' | 'egress-address' | 'pool' | 'mapped', ranges, map: [Piece], keepsPort: boolean }
Piece            { family, low, high, toLow }      low..high becomes toLow onwards, one to one
```

- Zones are resolved to links by the reader. `zone` on a link is only for display.
- `lines` are line numbers in the pasted text. Each rule, NAT rule and route has them.
- `negated` applies to the whole list. A negated list that contains a condition is still exact, because the condition is negated too.
- `protocol` may be `'any'`.
- `originalOut` and `outView: 'original'` are the link that the untranslated destination routes to. PAN-OS NAT rules match on it.
- `forcesOut` is for ASA NAT rules, which can choose the egress link in place of the route table.
- A `Piece` that does not line up on bit boundaries is split until it does. If that takes more than 1,000 parts, the NAT rule becomes "can't tell".

### Readers (`src/readers/`)

There is one file per vendor, plus `index.js`, which detects the vendor from the text.

**firewallintentconverter's readers are not reused.** They keep no line numbers.
In a test, the FortiGate reader turned a rule with an unknown match condition into a plain "allow" with no warning.
They are used only as a cross-check during development.
The SRX reader is based on `packetwalk/src/junos.js`, which already records every statement it does not understand.

Rules for each reader:

- Every statement in a section that affects the outcome is used, found in one of the two tables, or recorded as not understood. Outside a rule it goes in `notUnderstood` with its scope.
- Predefined services come from a table in the reader. A name that is missing from the table becomes a condition. It is never guessed.
- If a config holds several VDOMs, vsys, logical systems, tenants, contexts or non-default routing instances with interfaces, the user picks one. Without a choice the reader stops and lists them.

Behavior that each reader must get right:

| | SRX | FortiGate | PAN-OS | ASA (8.3 or later) |
|---|---|---|---|---|
| Input | `show configuration`, curly or `display set` | full or backup config | running config XML | `show running-config` |
| Rule order | zone pair, then global, then default policy; rules with `dynamic-application` come last in their context | file order | pre, local, post, then the default rules | interface ACL, then global ACL, then implicit deny |
| No match | deny, or `default-policy` | deny | allow in the same zone, deny between zones, unless overridden | with no ACL: allow from higher to lower security level |
| Same zone | needs a policy | zone `intrazone` setting | allowed by default | equal security levels need `same-security-traffic`, even when an ACL permits the traffic |
| Destination seen by rules | translated | the VIP object; with central NAT, the translated address | original address, translated zone | translated |
| Destination NAT | static, then destination rule sets | VIPs and VIP groups, central NAT | NAT rules in order | manual, automatic, after-auto |
| Source NAT | rule sets by zone, interface or routing instance; static NAT in reverse | per policy, IP pools, central SNAT; a one-to-one VIP also sets the source of the server's own sessions | NAT rules in order | the same three sections |
| IPv6 | `any` covers IPv6; forwarded only in flow mode | `srcaddr6` and `dstaddr6`; `all` is IPv4 only | `any` covers both | `any` covers both, `any4` and `any6` do not |
| Outbound rules | none | none | none | `access-group ... out` is a second stage |

A PAN-OS config that names a Panorama server but holds no pushed rules is incomplete. The reader says so, asks for the merged config, and marks the whole policy as not understood.

A PAN-OS vsys that has virtual wires and no layer 3 link is read as wires: each direction is a `dnat` entry that translates nothing and forces the way out, so no route is looked up. Unless multicast firewalling is on, a first rule permits multicast across the wire; with IPv6 firewalling off, another permits IPv6. NAT, PBF and SD-WAN rules there, subinterfaces and `tag-allowed` are not understood. A vsys with both wires and layer 3 links is read as before. This follows the vendor documentation and was not checked on a device.

FortiGate's `match-vip` behavior changed between FortiOS releases. The reader follows the version in the config header. If the version is missing or not covered by its table, it uses a condition.

If a builder is not sure how a vendor behaves, the case becomes a condition and is listed in `docs/limits/`. It is not settled by a guess.

### Link map (`src/links.js`)

Each link on the left is paired with one on the right, in this order:

1. The user's map.
2. The same name, when both sides are the same vendor.
3. The same connected subnet.

Everything else is unmapped, and an unmapped link that is enabled and has an address or a zone prevents a "same" verdict. The user can mark it as gone on purpose.
The report then says which rules on that side can still pass traffic through it.

The map is plain text, one pair per line, and `none` means gone on purpose:

```
port1 = ge-0/0/0.0
wan2  = none
```

### Comparison (`src/evaluate.js`, `src/compare.js`)

For each side, ingress link and IP version:

1. Split packets by the destination NAT rule they hit, including "none". Work in original addresses throughout: to apply a rule that sees translated addresses, fix the translated bits in the rule's set.
2. Find the egress link by longest prefix over connected and static routes. No route means dropped.
3. Run each stage, first match wins. A packet is forwarded when every stage permits it.
4. For forwarded packets, find the source translation.

The route table does not always settle the egress:

- If a side learns routes, only its connected subnets are certain. Any other destination has an unknown egress, because a learned route can be more specific.
- If a side steers traffic, every destination has an unknown egress.

When both sides leave it unknown for the same reason, the egress link counts as part of the packet, and the report says "if it leaves by X".
Two configs that both steer traffic qualify only if the steering text is the same. In every other case the result is "can't tell".

Links with the same rules and routes on both sides are compared once and reported together.

Then compare the two sides:

| Kind | Meaning |
|---|---|
| `opened` | dropped on the left, forwarded on the right |
| `closed` | forwarded on the left, dropped on the right |
| `changed` | any other difference in outcome, such as a new next hop, translated address or firewall address |

Each difference is split by the pair of rules that decided it. It also records the cause: `policy`, `route`, `destination-nat`, `source-nat` or `own-address`.

- Egress links are compared through the link map.
- Source translations are compared by address: the interface's own address, the pool's ranges, or the exact one-to-one mapping. An address that comes from DHCP is a condition.
- One cause that touches many rules, such as a new WAN address, is reported once with a count.
- Traffic delivered to the firewall itself on both sides is not compared. If only one side owns the address, that is a `changed` difference with one line per address.

Each difference has source ranges, destination ranges and services, listed as ranges.
If the listed box is larger than the real set, the report says "within" and still gives an exact example packet.

Differences are sorted: `opened` first, then `closed`, then `changed`. Within each kind, larger services and address ranges come first.
A difference that only affects sources which the routes place behind another link goes last, marked "unlikely source".

### Checking its own answer (`src/oracle.js`)

`oracle.js` takes one packet and one model and works out the outcome with plain loops. It does not import the set engine or `evaluate.js`.

- Each example packet is run through the oracle on both sides before it is reported.
- After any verdict, 2,000 packets picked near rule boundaries are run on both sides and checked against the sets.
- Any disagreement stops the run with "internal error, do not trust this result".

### Report (`src/report.js`)

One report object, three forms: text, JSON (`"schema": 1`) and Markdown.
Config text placed in Markdown is escaped, because a pull request is untrusted input. Control characters are removed from terminal output.

## The three ways to use it

### Web page

`build.mjs` inlines everything into one `index.html`, as packetwalk does, with a hash-pinned Content Security Policy and no network access.

From top to bottom:

1. The name, the mark and one line about what it does.
2. Two panes, old and new. Paste or drop a file. Each shows the detected vendor and the number of rules.
3. The link map as a table of pairs, filled in, with a picker for each.
4. The verdict in one large line.
5. The wall: one brick per rule in the old config. Same bricks are green with `=`, different are red with `≠`, can't tell are yellow with `?`. Rules that exist only in the new config and cause a difference form a second, shorter row.
6. The selected brick's differences in plain words, with the config lines from both sides.
7. What could not be judged, and what was not compared.

It opens with a synthetic FortiGate to SRX example already compared, with the lost DNS over TCP in it.
Controls: Compare, Swap sides, Load the example, Copy report. The page stays responsive while it works and can be stopped.
It works at 360 px wide, by keyboard, and in light and dark themes. Colors and type come from the mechub brand page. Red, yellow and green are always paired with a sign.

### Command line

```
samewall old.conf new.conf [--map links.txt] [--left-context NAME] [--right-context NAME]
                           [--format text|json|markdown] [--max-nodes N]
```

| Exit code | Meaning |
|---|---|
| 0 | same |
| 1 | different |
| 2 | can't tell |
| 3 | error, including "too large" and a failed self-check |

It needs Node 22 or later and has no dependencies. `npx github:mechubsec/samewall` works once the repo is public. Publishing to npm is not part of version 1.

### GitHub check

`action.yml` is a composite action. Its inputs are `path`, `map`, `comment` (default false) and `fail-on` (`different`, `cannot-tell` or `never`; default `different`).
It compares the file at the pull request's base commit with the file at its head, and writes the Markdown report to the job summary.
With `comment: true` it also keeps one comment up to date on the pull request. If the token may not comment, as on a fork, it writes only the summary.
When "can't tell" passes because `fail-on` is `different` or `never`, the comment and the summary open with a warning that a green check does not mean the two configs are the same.
The report under it lists what samewall could not read first.
Inputs reach the shell through environment variables, never by substitution into the script.

## How we know it works

All of these run in CI unless marked local.

1. **Engine.** Random formulas over small fields match a brute-force truth table.
2. **Same office, four dialects.** One small office with NAT, a VPN link, IPv6 and about 15 rules is written by hand for all four vendors. All six pairs must be "same".
3. **False "same" traps.** One test for each case the design review found: a condition behind destination NAT, a Panorama config without pushed rules, an unmapped link covered only by `any` rules, equal ASA security levels, a new next hop, and a new WAN address.
4. **Planted changes.** At least 12 kinds of change per vendor, such as a widened mask, a swapped rule order, a lost protocol or a dropped negation. Each must be found, with the right rule and a true example packet.
5. **Harmless rewrites.** Renamed objects, flattened groups, split rules, reordered rules that do not overlap, and curly against `display set`. All must be "same".
6. **Unknown statements.** An invented statement is inserted at each place in each sample that affects the outcome. A second set uses real statements that widen a rule, such as FortiGate `internet-service`. The verdict must never be "same".
7. **Oracle.** 100,000 packets per sample, random and near boundaries, with no disagreement.
8. **Speed.** 1,000 rules on each side with ten links finishes within 20 seconds in Node on a desktop computer (local; CI checks 200 rules).
9. **Cross-check (local).** Rule, object and NAT counts agree with firewallintentconverter's readers on its sample configs. For SRX, verdicts for single packets agree with packetwalk.
10. **Known case (local).** fwdemo's FortiGate config against its converted SRX config reports the DNS over TCP loss.
11. **Real device (local, only if the owner agrees).** At least 200 packets on a lab vSRX: `show security match-policies` must agree with samewall. Read-only commands, no config change.

If check 11 is not run, the README says that results have not been compared with a real device.
Configs from real devices are never committed. Samples use documentation addresses and private ranges only.

## Repository

```
README.md  LICENSE  action.yml  build.mjs  package.json  index.html (built, committed)
bin/samewall.js
src/  sets.js model.js links.js evaluate.js compare.js oracle.js report.js app-names.js
      readers/{index,srx,fortigate,panos,asa}.js   page.html ui.js sample.js
tests/  docs/limits/
```

- Plain JavaScript modules with JSDoc. No dependencies and no bundler. Tests use `node --test`.
- XML is read by a small parser in the PAN-OS reader. It rejects DOCTYPE and entity declarations.
- Object lookups by name use `Map` or `Object.hasOwn`, because names come from the config.
- CI job `test`, with actions pinned by commit, as in packetwalk. A test fails if `index.html` is stale.
- The repo starts private. It becomes public, with `main` protected, when the owner says so. The mechubsec plan does not allow protected branches on private repos.

## Build order

1. Model, set engine and oracle, with tests. The model is frozen here.
2. In parallel: four readers, and evaluate with compare and links.
3. In parallel: page, command line with report, GitHub action, and the four-dialect sample office.
4. Checks 1 to 10, an independent review of each part, and fixes.
5. README with real output, screenshot, brand check, and drafts of the project cards for the two sites.

Each part is its own pull request, small enough to review in one sitting. The set engine and each reader go through the Codex review gate.
If time runs short, cut in this order: the GitHub action's comment option, then ASA, then PAN-OS. Do not cut the oracle or checks 3 and 6.
A vendor that is cut is left out completely and named in the README.

## Risks

| Risk | What we do |
|---|---|
| A vendor rule is misread, so "same" is wrong | Unread rules count as "can't tell", the oracle, planted changes, and the real-device check. The oracle shares the reader's model, so it cannot catch a misread config. Checks 2, 9, 10 and 11 cover that. |
| "Can't tell" appears so often that the tool is useless | Shared conditions, app names across vendors, and grouping by cause |
| Large configs run out of memory | Growing storage, a hard limit and a clear message |
| Link mapping is tedious | Automatic pairing by subnet, and one text format that can be reused |
