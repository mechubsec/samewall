# Juniper SRX: limits

Checked on a vSRX running Junos 23.4R2-S5.5: 309 policy queries, all agree. Forwarding was not checked there.

NAT reading was compared with `show security nat … rule all` on three lab vSRXs (Junos 23.4R2-S5.5, 24.4R1.9 and
26.2R1.7): five rules, three of them source NAT to the interface address, one destination NAT with a port change and one
static NAT. Zones, match addresses and ports, and translations agree. No traffic was sent, so which packets a device
translates was not checked, nor the order of overlapping rules, source pools or anything the five rules do not use.

What the reader does not judge, or judges on weaker evidence. Unless said above, none of it has been checked on a device.

## Read as "can't tell"

- A forwarding table export policy that does anything but `accept` and `load-balance`, or that is not defined: it may keep routes
  out of forwarding.
- A VLAN without a routed interface that joins two or more ports: what is switched between them is not compared.
- An application that is not in the reader's table, such as `junos-snmp` (Junos has none), `junos-persistent-nat` (ports on
  protocol 255) and `junos-gprs-sctp` (port 0). A custom application matched by RPC program or UUID. The rule is unread.
- Predefined applications matched by RPC program or UUID are a yes/no condition.
- Policy-based VPN (`then permit tunnel`), firewall authentication, `uac-policy` and any application service that is not an inspection profile.
- Destination NAT to a pool of several addresses, NAT64 and NPTv6, static NAT that does not map one to one, and a pool in another routing instance.
- A packet that a more specific NAT rule set covers but none of its rules match: whether a less specific rule set is then tried is a condition.
- Forwarding table filters (`forwarding-options family ... filter`), and APBR in any form: the egress is unknown.
- Firewall filters on transit interfaces. Each is an unread rule; a filter that redirects (`routing-instance`, `next-ip`) also makes the egress unknown.
- IPv6 when `security forwarding-options family inet6 mode` is not set. The default differs between platforms.
- `source-address-excluded` or `destination-address-excluded` with addresses of one IP version only, when IPv6 is forwarded.
- `apply-groups` or `interface-range` where the result is not certain: a second value for a setting that takes one, the other of
  two choices, a new policy or NAT rule or a new filter term beside others (its place in the order), an unknown group,
  `${node}` unless both node groups cannot change forwarding, patterns beyond `*` and `?`. A second value in a list such as
  a policy's `source-address` also counts as uncertain. Export with `show configuration | display inheritance | no-more` instead.
- A plain and a `display inheritance` export of one device give the same unread entries only where every group and range
  was applied and nothing uses `apply-path`.
- `next-table`, several next hops of equal preference, and a next hop that is not on a connected network.

## Routing instances

One instance is compared at a time. A policy, NAT rule set or route-sharing statement that joins it to another is listed as not
understood. It does not count when both configs are identical in structure, so that the statement means the same on both sides. Policies wholly in other
instances are listed as not compared.

## Not compared

- Interface MTU.
- `security flow` settings, apart from `aging`, `tcp-initial-timeout` and `time-wait-state`: some decide whether a packet passes,
  such as `allow-dns-reply` and `tcp-session no-syn-check`. They are listed, and `drop-matching-*` is not understood.
- `security alg` settings.

## Passed over, though they can matter

The report does not mention these. Each one acts on something samewall does not model.

- `persistent-nat`, `address-persistent` and the port allocation of pools: which pool address and port a session gets.
- `tcp-rst` in a zone and `policy-rematch`: replies and existing sessions.
- `security ike`, `pki`, `macsec`, `dynamic-vpn` and `remote-access`: whether a tunnel or a peer comes up. All tunnels are taken to be up.
- `security dynamic-address` and `user-identification`: where a named condition gets its members.

## Assumptions

- The port and VLAN a link hangs on are compared (for an `irb`, its VLAN, that VLAN's ports and their layer 2
  filters; for `st0`, its VPN and IKE gateway; for `reth`, the chassis cluster). Descriptions, speed, duplex, traps and MTU are
  left out, and a VLAN goes by its ID. A difference is an assumption that both are the same network.
- An `irb` that no VLAN names, or whose VLAN has no port that is configured and not disabled, is down. Whether a port has a
  signal is not in a config. Anything else that has to do with switching and is not known to this reader, such as 802.1X, a voice
  VLAN, VXLAN, a bridge domain or an unexpanded group, leaves it up.
- Ports of one VLAN switch to each other without policy. With a routed interface this shows only in that link's assumption.
- The order of policies with `dynamic-application` is not settled. Juniper's CLI reference says a policy without one, or with
  `none`, ends the lookup wherever it stands; other material says policies are tried as written. It is also not said where
  `any` stands, or whether a zone pair's policy for applications comes before a global policy without one. Where an order
  changes what is done to some zone pair, every order is a yes/no condition. Addresses and services are not weighed for this.
- An address by DNS name is a condition named after its text, so name servers and `static-host-mapping`, which decide what it
  resolves to, are not compared.
- An IPsec tunnel with a traffic selector is taken to be up, so the route to its `remote-ip` exists. A selector for
  0.0.0.0/0 or ::/0 is not understood.
- The predefined application table is `junos-defaults` as read from Junos 23.4R2. Other releases can differ.
- An ALG (`application-protocol`) does not change which first packets match. The sessions it opens later (FTP data, SIP media)
  belong to the first one and are not compared, and a custom application with a different ALG setting is not told apart.
- `permit destination-address drop-translated` and `drop-untranslated` drop the refused packets; they are not passed to the next policy.
  The CLI reference says "drop", but does not say this in so many words.
- With `dynamic-application`, the first packet is judged by a yes/no condition for the application. Unified policies can permit
  the first packets before the application is known; that is not modeled.
- Without `primary` on an interface, source NAT `interface` uses the numerically lowest address.
- Schedules are compared as local times. Different time zones on two devices are not detected.
- `persistent-nat` adds state for later sessions and is ignored.

## Not read

- Tenant systems, and routing instances inside a logical system. The reader stops.
- Packet mode for IPv4 or MPLS. The reader stops.
- A config cut off in the middle of `display set` output looks like a shorter config. A cut-off curly config is refused.
