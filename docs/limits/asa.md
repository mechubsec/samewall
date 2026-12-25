# Cisco ASA reader: limits

Read from `show running-config` of ASA 8.3 or later, routed mode, one context. A config without its `: end` or
`Cryptochecksum:` line is refused as cut off. None of this has been checked against a device.

## Encoded from Cisco's documentation

- Order: interface access list, then global list, then implicit deny. Once a global list is bound, security levels
  permit nothing. Outbound lists are a second stage.
- Equal security levels need `same-security-traffic permit inter-interface`, even when a list permits the traffic.
- Access lists see real (untranslated) addresses.
- NAT, in three sections: manual rules, object NAT (static first, then fewest addresses, lowest address, object
  name), after-auto ([NAT Basics](https://www.cisco.com/c/en/us/td/docs/security/asa/asa922/configuration/firewall/asa-922-firewall-config/nat-basics.html)).
  In sections 1 and 3 the first rule in the order written that matches settles source and destination. In section 2
  they can be translated by two rules, and a match of either ends the search for section 3. A rule that names
  interfaces chooses the egress interface when it translates the destination; with `route-lookup` it applies only
  where the route table already agrees. An address written in an object `nat` line takes the netmask of the object's
  subnet.
- Reverse-path check of NAT: a new session is dropped when its reply would hit a translating rule that the session
  itself did not. So a packet sent straight to a server's real address is dropped when the server has static or
  dynamic NAT toward that interface.

## Assumed, not verified

- A manual rule without a destination clause that matches a flow also stops later rules, in any section, from
  translating its destination.
  It adds no source to a session whose destination another manual rule translated. Whether such a section 1 rule
  applies after an object rule translated the destination is not known: "can't tell".
- In the reverse-path check, the first rule in table order that matches the reply decides, identity rules included.
- A tracked static route is taken to be up.
- `lt 1024` includes port 0.

## `unidirectional` twice NAT: not known

Cisco says only that the destination side cannot start sessions. Two questions are left open, and each is a
condition, so the answer for those packets is "can't tell":

- Whether a session that such a rule translates passes the reverse-path check
  (`asa:unidirectional passes the reverse-path check`).
- Whether such a rule counts in the check of other sessions.

On a device this settles the first, with the session's own addresses and ports (here a rule that translates
203.0.113.3 on outside to a server):

```
packet-tracer input outside tcp 192.0.2.9 40000 203.0.113.3 443 detailed
```

The `Phase: NAT` / `Subtype: rpf-check` entry shows `ALLOW` or `DROP`.

## Lines that can affect forwarding

Reported as not understood: `ip audit` lines that drop or
reset or that are applied to an interface, `threat-detection … shun`, `crypto map … set reverse-route`, a
`dynamic-access-policy-record` that holds more than its name and priority.

Listed as not compared: a TCP syslog host (which refuses new sessions while it is down), `service-policy`,
`ip verify reverse-path`, `filter`, proxy ARP.

Passed over, though they can matter:

- `mtu` and `fragment`: packet sizes and fragments are not modeled.
- `timeout`: how long a session lives is not modeled.
- `class-map`, `policy-map`: take effect through `service-policy`, which is listed as not compared.
- Name servers: a rule with an FQDN is compared by the name, and the servers are listed as not compared. Without
  `dns domain-lookup` on any interface the condition is a different one.
- `aaa-server`, `ldap`, `group-policy`, `tunnel-group`: who may use a VPN, and as what, is not compared.

## VPN (`sysopt connection permit-vpn`)

On by default. Decrypted traffic then skips interface access lists, in and out. A packet header does not say whether
it came through a tunnel, so the reader adds a permit that rests on a condition: packets the list would drop are
"can't tell".

- Site-to-site crypto maps: limited to the addresses in the crypto access lists, mirrored, as they are on the wire.
- Dynamic crypto maps, IKEv2 client services, WebVPN: any address.
- Route-based tunnels (VTI): Cisco's documents disagree on whether the bypass applies, so it is conditional too.
- A `vpn-filter` is not read; its presence is reported as not understood.
- A cleartext packet that a crypto map would drop is not modeled.

## Ports, VLANs and equal routes

Each link carries the ports, VLAN settings, bundle and bridge-group members under it, and the config carries its
`zone`, `zone-member` and `maximum-paths` lines. A comparison sees a change there; the reader does not work out what
it does. A link is down when it, its parent port, or every member of its bundle is shut. A VLAN interface is not
marked down for its member ports.

## IPv6 on an interface without it

IPv6 is disabled on an interface until it has an `ipv6 address` or `ipv6 enable` (ASA command reference, `ipv6 address`
and `ipv6 enable`). No Cisco page was found that says what happens to IPv6 packets arriving there, so the answer for
them is "can't tell" (`carries: null`). IPv4 on an interface without an IPv4 address is not marked.

## Not read

- An unknown option on a route or a NAT rule: what was read is kept and the line is reported. A `tunneled` default
  route is left out and reported. An unknown line under an object that NAT uses is passed over and reported; access
  list entries that use the object are unread.

- Two `nat` lines for one object: Cisco's NAT guide allows one and does not say what a second does. The later one
  is read and the earlier one is reported as not understood. A second interface with the same `nameif` is skipped
  and reported.

- Multiple-context system configs, transparent mode, versions before 8.3.
- Text shown for a line that is not understood is the place and the first word, if that is an ASA command word the
  reader lists, never the rest of the line.
- VRFs: one routing table is read at a time, and every VRF route or interface line is reported as not understood.
- NAT between IPv4 and IPv6, static NAT between address sets of different shapes, pools with interface fallback,
  NAT to an interface address that comes from DHCP: listed as not understood.
- `established`, `aaa` on through traffic, traffic zones, bridge groups, `per-user-override`: listed as not understood.
- Downloadable and per-user access lists from an AAA server are not in the config.
- Inspection (`service-policy`), including the extra connections it opens, proxy ARP, reverse-path verification
  and which traffic a tunnel encrypts are not compared.
- An undefined name makes its rule unread.
- A time range is written in the shared `schedule:` form when it is `periodic` or a full `absolute`; other forms
  match only another ASA with the same text.

## The sample office

Rules 11 and 12 are static object NAT with `service`. Such a rule also translates sessions the server itself starts
from port 443 or 22, so rule 9 has the source 10.1.20.16/28, which leaves the server out. The tunnel interface has no address, which the office table asks for; a real VTI needs one.
