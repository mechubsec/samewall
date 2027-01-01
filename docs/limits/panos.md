# PAN-OS reader: limits

Input is the running config as XML of one firewall. On a Panorama-managed firewall it must be the merged config
(`show config merged`). Panorama's own config is refused.

## Virtual wires

This follows the vendor documentation. On a device, only the match of security rules by the zones of a wire was checked,
not the forwarding, multicast or IPv6 behaviour below.

- Read only where the vsys has no layer 3, VLAN, loopback or tunnel interface of its own. A wire joins two plain
  ethernet or aggregate-ethernet ports: what arrives on one leaves by the other, with no route lookup, and the
  security rules judge it by the two zones.
- Unless multicast firewalling is on for the wire, multicast (224.0.0.0/4, ff00::/8) crosses without a look at the
  security rules. With IPv6 firewalling off, so does IPv6. The report shows this as the rule
  `virtual wire NAME: multicast` or `virtual wire NAME: IPv6`; it is not counted among the rules of the config.
- Not understood (never "same" unless identical on both sides): a vsys with both virtual wires and layer 3
  interfaces; subinterfaces; `tag-allowed` other than 0; a wire with a missing, foreign or non-virtual-wire
  interface; an interface in two wires, in no wire (packets there are taken to be dropped) or in no virtual-wire
  zone; layer 2, tap and external zones; every enabled NAT, PBF and SD-WAN rule, with its position.
- Traffic that is not IP is not compared.

## Read as a condition, or not understood

- `ping` and `ping6` are matched as ICMP, in a match of their own when other applications stand beside them.
  `icmp`, `ipv6-icmp`, `igmp`, `gre`, `ipsec-esp`, `ipsec-ah`, `eigrp`, `ospf`, `pim` and `vrrp` stay App-ID
  conditions, limited to their IP protocol; the names and numbers were not confirmed against Applipedia.
- `application-default` with any application other than `ping` or `ping6`: the reader has no port table, so the
  default ports are a condition. It is shared between PAN-OS configs with the same applications and custom definitions.
- App-ID, custom applications, application filters, users, HIP, URL categories, device objects, regions, external
  lists, FQDN and wildcard addresses, dynamic address groups and schedules are conditions.
- Not understood (never "same" unless identical on both sides): logical routers (advanced routing), application
  override, authentication and tunnel-inspection rules, tap and external zones, layer 2 zones and, beside layer 3
  interfaces, virtual-wire zones
  (their key holds the virtual wires, VLAN objects, switched ports and subinterface tags),
  NAT64, NPTv6, dynamic destination translation, destination translation to several addresses, translated port over
  256 or more ports, static source NAT for more than one source range.
- A negated address list with one IP version on a firewall that has both.
- ECMP turned on where equal-cost routes differ. A `shared/rulebase` security or NAT rulebase.
- A schedule that covers the whole week is ignored; every other schedule is a condition and an assumption.
- Static routes through `next-vr` or an FQDN next hop. With several virtual routers, one is read. Traffic between
  routers or to an external zone is not compared: each enabled security, NAT, PBF or SD-WAN rule that reaches across is
  listed as not understood (identical on both sides it does not block), with its position, as are `next-vr` routes,
  redistribution profiles and the default rules. Rules wholly elsewhere are listed per router as not compared.

## Assumptions not checked against a device

- The application `ping` is ICMP type 8, and `ping6` is ICMPv6 type 128. Whether `ping` also admits an unsolicited
  echo reply (type 0) as a new session is not settled.
- The XML layout of pushed Panorama rules (`config/panorama/...`, `config/shared/pre-rulebase`,
  `vsys/pre-rulebase`) was not confirmed against public documentation or a device. Unknown elements there are listed
  as not understood.
- The reverse rule of bi-directional static NAT matches any source zone and address, towards the zone of the
  original rule, with the original rule's service.
- A static route's preference is its admin distance (default 10), then its metric (default 10).
- Recurring and one-time schedules are compared by their text, with the key
  `schedule:daily=…`, `schedule:weekly monday=…;…` or `schedule:once=…` (times sorted, joined by commas).

## Not modelled

- Application dependencies and implicitly allowed applications.
- Directory group membership, and dynamic content (predefined applications, lists): only the config is compared.
- An interface without `ipv6 enabled` is marked as dropping IPv6 that arrives on it: the global counter
  `flow_ipv6_disabled`, "IPv6 disabled on interface", has drop severity
  ([knowledge base, global counters](https://knowledgebase.paloaltonetworks.com/KCSArticleDetail?id=kA10g000000CloNCAS),
  read through a search summary). With IPv6 firewalling turned off globally, the documentation does not say what
  happens to IPv6 packets on an enabled interface, so that is unsettled.
- Which port and VLAN a link hangs on is compared only as an assumption; the ECMP settings count where routes tie.
- Settings that can touch a transit packet and are not compared, listed where present: MTU, TCP MSS adjustment,
  static ARP and neighbor entries, NDP proxy, Bonjour reflector, multicast routing, BFD on a static route, DHCP
  relay, QoS on interfaces and QoS marking, device settings (session, TCP, application, content inspection), vsys
  settings and GlobalProtect.
- Other children of `deviceconfig` `system`, `setting` and `high-availability` are named in one not-compared entry,
  "system settings: …" (not `hostname`, `timezone` or `panorama`).
- Management access: an interface with an `interface-management-profile` is listed. What the profile allows is not compared.
- Path monitoring, zone protection, security profiles, QoS, decryption, DoS rules
  (each listed, including those that deny), NAT pool fallback, DNS rewrite
  and IPsec selectors are listed as not compared.

## Passed over, though they can matter

The report does not mention these. Each one acts on something samewall does not model.

- Replies and inspection: `icmp-unreachable`, `disable-server-response-inspection`, log settings.
- Load and failover: packet buffer protection, `net-inspection`, resource limits. All links that are not switched off are taken to be up, LACP and LLDP included.
- Where a named condition gets its members: User-ID agents, group mapping, `vm-info-source`, DNS servers for FQDN objects.
- Certificates and decryption settings: they act through decryption rules, which are listed as not compared.
- `target` in Panorama rules: the merged config is taken to hold only the rules of this firewall.
