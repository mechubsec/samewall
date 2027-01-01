<p align="center"><img src="mechub-mark.svg" width="64" alt="mechub mark"></p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="core-axiom.svg">
    <img src="core-axiom-light.svg" width="604" alt="Core axiom: Deterministic decides. The model explains. A human approves.">
  </picture>
</p>

# samewall

> a mechub project — do these two firewalls treat every packet the same?

![The built-in example: 12 old rules as bricks, one of them different](docs/screenshot.png)

samewall reads two firewall configs and compares all possible traffic, not a list of test packets.
The two can be from the same vendor or from different ones: Juniper SRX, FortiGate, Palo Alto Networks PAN-OS and Cisco ASA.

| Verdict | Meaning | Exit code |
|---|---|---|
| Same | Every packet it compares is treated the same on both. | 0 |
| Different | It shows which packets differ, an example packet, and the rule and lines on each side. | 1 |
| Same, if these assumptions hold | Nothing differs, but it rests on something you have to confirm, such as a link that moved to another VLAN. | 2 |
| Can't tell | Something in the configs, or outside them, decides this. It names what. | 2 |

An error, such as a config it cannot read, gives exit code 3 and no verdict.

"Treated the same" means: dropped on both, or sent out of the matching link to the same next hop with the same address translation.
A statement that samewall does not know is never skipped in silence. It leads to "can't tell" or is listed under "Not compared".

## Use it in a browser

Download `index.html` and open it. It starts with an example. Nothing you paste is stored or sent: a Content Security Policy blocks all network access.

## Use it on the command line

It needs Node 22 or later and has no dependencies.

```
$ git clone https://github.com/mechubsec/samewall && cd samewall
$ echo 'st0.0 = tunnel.1' > links.txt
$ node bin/samewall.js tests/samples/office.srx.set tests/samples/office.panos.xml --map links.txt
SAME
These two firewalls treat every packet the same, for the traffic compared.
old: office-srx (srx, 21 rules)
new: office-fw (panos, 15 rules)
…
```

The map file says which interfaces belong together. samewall pairs those in the same subnet by itself, so you only name the rest, one pair on each line. Here that is the VPN tunnel.

Without the policy that keeps the kiosk out of the server network, the same office looks like this:

```
DIFFERENT
These two firewalls do not treat every packet the same: 2 differences.
old: office-srx (srx, 21 rules)
new: office-srx (srx, 20 rules)

Differences (2)

1. OPENED: policy, IPv4
   Hosts in 10.1.10.200 on ge-0/0/1.0 can now reach 10.1.20.10 on ge-0/0/2.0 by
   tcp 22 and tcp 443.
   from: ge-0/0/1.0
   to: ge-0/0/2.0
   sources: 10.1.10.200
   destinations: 10.1.20.10
   services: tcp 22, tcp 443
   example: tcp 10.1.10.200:40000 -> 10.1.20.10:443, in ge-0/0/1.0, out
       ge-0/0/2.0
   old: dropped by trust to dmz/block-kiosk (lines 57-58)
   new: allowed by trust to dmz/users-app (lines 67-68)
…
```

`--format json` and `--format markdown` give the same report for programs and pull requests.
`--left-context` and `--right-context` choose a VDOM, vsys, VRF or routing instance when a config has several.

## Use it on pull requests

For a repository that holds firewall configs, this fails the check when a pull request changes what the firewall does, or when samewall can't tell:

```yaml
on: pull_request
permissions:
  contents: read
  pull-requests: write # only for the comment
jobs:
  samewall:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: actions/setup-node@v7
        with:
          node-version: 22
      - uses: mechubsec/samewall@125178a99e0496ba0f076fa799a38cd5783b68c1 # v0.1.0
        with:
          path: firewalls/office.conf
          comment: 'true'
          fail-on: cannot-tell
```

Settings to know:

- `fail-on` is `different` by default, and "can't tell" then passes. The comment and the job summary then open with a warning that a green check does not mean the two configs are the same,
  and list what samewall could not read. Use `cannot-tell` if people you don't fully trust can open pull requests:
  otherwise a widened rule passes when a word that samewall doesn't know is added to it. If your config always gives "can't tell", it fails every pull request, so try it first.
- `map` names a link map file in the repository. It is read as it was before the pull request, so a change to it counts from the next one on.
- `comment: 'true'` keeps one comment for each `path` up to date. Pull requests from forks get no comment, only the job summary, and a cancelled run leaves the old comment. It names its commit.

What it does not do for you:

- Someone can change the workflow file in the same pull request. Make the check required and have an owner review changes to `.github/`.
- It compares with the tip of the base branch. Require branches to be up to date, or a pull request that is behind shows changes it didn't make.
- A config that is new in the pull request passes, because there is nothing to compare it with. A deleted or renamed one fails.

The report names addresses, interfaces and rules, but never quotes config lines, because they can hold passwords. Everyone who can read the pull request can read the report.

## How it works

1. A reader for each vendor turns the config into the same small model: links, routes, address translation and rules.
2. All packets with the same outcome become one set, stored as a binary decision diagram. The set of packets with different outcomes is then exact.
3. What a packet header cannot decide, such as an application, a user or a schedule, is a yes/no condition. If one such condition makes the difference, the report says "when".
4. A second, simpler engine works out about 2,000 single packets by itself. If the two disagree, samewall stops with an error and gives no verdict.

## Limits

- It compares the first packet of a new session through the firewall. Traffic to the firewall itself, inspection profiles, screens and logging are not compared.
- **One routing table at a time.** Traffic between routing instances, virtual routers, VRFs or VDOMs is not followed. If each WAN link has its own routing instance, most changes give "can't tell".
- When both firewalls run a routing protocol and that part of their configs differs, the best result is "Same, if these assumptions hold".
- What each reader does not judge: [SRX](docs/limits/srx.md), [FortiGate](docs/limits/fortigate.md), [PAN-OS](docs/limits/panos.md), [ASA](docs/limits/asa.md).

## What was checked, and what was not

- Policy matching of the SRX reader was compared with one real device, a vSRX running Junos 23.4R2-S5.5: 309 `show security match-policies` queries, all agree.
  Forwarding and NAT were not checked there.
- How the SRX reader reads NAT rules was compared with the rule listing of three lab vSRXs, five rules in all: they agree. No traffic was sent, so translation itself was not checked.
- Rule matching of the PAN-OS reader was compared with one real device, a PA-VM running PAN-OS 12.1 with ten simple rules: 119 `test security-policy-match` queries.
  In 97 the device named the same rule and action. In 22 no rule matched, as predicted; the device does not say what its default rules then do.
  Asked again on a later 12.1 release, all 119 got the same answers.
  Applications, users, external lists, NAT, routing and forwarding were not checked there.
- The FortiGate and ASA readers follow the vendor documentation. They have not been checked on a device.
- The comparison was tested with thousands of random pairs of firewalls against a separate, simpler engine that works packet by packet. No pair was called "same" when a packet differed.
- The GitHub check was tried on one real pull request: a changed config failed it with a comment, and undoing the change turned it green.
- The page was tested in Chromium and in headless Firefox 162. In Firefox: the example, the five sample configs opened from files, brick and button clicks,
  arrow keys in the wall, swapping, link pairing and Stop, and the layout at 360, 768 and 1440 pixels, light and dark.
  Not checked: Safari, a screen reader, a real clipboard, a real file drag, and Enter or Space on a button in Firefox.

Confirm on the device before you rely on a result.

## Develop

```
npm test        # node --test, no install needed
npm run build   # writes index.html
```

The [design](docs/superpowers/specs/2026-12-24-samewall-design.md) explains the rules in full.

## Security

Report vulnerabilities [privately](https://github.com/mechubsec/samewall/security/advisories/new), not in a public issue. See the [security policy](https://github.com/mechubsec/.github/blob/main/SECURITY.md).

Unofficial community project, not affiliated with Cisco, Fortinet, HPE, Juniper or Palo Alto Networks.

Licensed under [MIT](LICENSE).
