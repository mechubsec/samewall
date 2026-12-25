# Juniper SRX: limits

What the reader does not judge, or judges on weaker evidence. None of it has been checked on a device.

## Read as "can't tell"

- An application that is not in the reader's table, including `junos-snmp`, `junos-smtps`, `junos-pop3s`, `junos-rdp`, `junos-vxlan`
  and every application defined by an RPC program or UUID. The rule is unread.
- Policy-based VPN (`then permit tunnel`), firewall authentication, `uac-policy` and any application service that is not an inspection profile.
- Destination NAT to a pool of several addresses, NAT64 and NPTv6, static NAT that does not map one to one, and a pool in another routing instance.
- A packet that a more specific NAT rule set covers but none of its rules match: whether a less specific rule set is then tried is a condition.
- Firewall filters on transit interfaces. Each is an unread rule; a filter that redirects (`routing-instance`, `next-ip`) also makes the egress unknown.
- IPv6 when `security forwarding-options family inet6 mode` is not set. The default differs between platforms.
- `source-address-excluded` or `destination-address-excluded` with addresses of one IP version only, when IPv6 is forwarded.
- `apply-groups` with a group that holds more than system, SNMP, chassis or management port settings. Paste the output with `| display inheritance` instead.
- `next-table`, several next hops of equal preference, and a next hop that is not on a connected network.

## Assumptions

- The predefined application table comes from published `junos-defaults` listings of older releases, not from Juniper's current documentation,
  which names applications differently and gives no protocol for many of them. A release may define a name differently.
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
