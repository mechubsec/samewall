# FortiGate reader: limits

## Refused

- Transparent mode and policy-based NGFW mode.
- A config without `config system interface` and `config firewall policy`, or with an unclosed `config` or `edit` block.
  A config cut exactly between two top-level blocks cannot be detected.

## Read as "can't tell" (unread, a condition, or not understood)

- IPv6 virtual IPs (`vip6`, `vip46`, `vip64`), NAT46 and NAT64, `firewall policy6` and other old separate policy tables.
- Load-balancing, DNS-translation and FQDN virtual IPs, several mapped ranges, external address 0.0.0.0.
- Virtual IPs that overlap on address, interface and port.
- ICMP (IPv4) services in a rule that also covers IPv6: releases differ on whether they match ICMPv6.
- IP pools with `source-startip` or `nat64`; a pool policy that covers an IP version without a pool.
- Internet service groups and custom internet services, `internet-service6`, reputation, ZTNA, disclaimers, `tos`.
- Policy-based IPsec (`action ipsec`), VRFs other than 0, virtual wire pairs, captive portal on an interface.
- Predefined services whose ports are not in the reader's table (NTP, SIP, LDAP and others) become a condition
  when the config does not define them. A backup normally does.

## Releases and full exports

- One `srcaddr-negate` / `dstaddr-negate` flag covers IPv6 in 7.0 and 7.2.0; IPv6 has its own flags in 7.2.3 and later 7.2,
  7.4 and 7.6. In any other release it is a condition.
- Statements at the default of the 7.4.4 CLI reference are ignored (policy, address, address6, service, VIP, interface,
  static route, system settings, pool). A default that differs in another release would be misread. Settings the
  reference does not list, or lists as model-dependent, stay "not understood" or unread.
- A service with `set iprange 0.0.0.0` is read as unrestricted: the reference gives the default as empty.

- An IPv4 static route without a priority has 0 in 7.0.0 and 1 in 7.0.12+, 7.2, 7.4 and 7.6 (the CLI reference
  pages for 7.0.0, 7.0.12, 7.2.0, 7.4.4 and 7.6.0; other patches of 7.2 to 7.6 are assumed alike). Elsewhere, a route
  without one that ties on destination and distance is "not understood".
- UDP-Lite (protocol 136): a service has a separate `udplite-portrange`, so TCP and UDP ports do not match it. A service
  that sets `udplite-portrange` is unread, because the model has no ports for protocol 136.

- IPv6 arriving on an interface with no IPv6 address, DHCPv6 or SLAAC: no Fortinet page found says whether it is
  forwarded (interfaces can have a link-local address without any of these;
  [community search](https://community.fortinet.com/t5/FortiGate/Technical-Tip-How-to-ensure-that-the-firewall-will-not-respond/ta-p/305987)
  covers only traffic to the firewall). The link says "not settled" (`carries: { 6: null }`).

## Not compared, or only listed

- Management access: an interface with `allowaccess` or `ip6-allowaccess` is listed. What it allows is not compared.
- Which port and VLAN each link uses is compared between two FortiGate configs: a difference becomes an assumption to
  confirm, not a difference in outcomes. Against another vendor only VLAN IDs are compared, where both sides have one.
- Equal routes: a change of ECMP mode, path count or weights, where routes tie, is "can't tell".
- Proxy ARP, including `arp-reply disable`.
- The clock and time zone behind schedules.
- Multicast: FortiOS uses multicast policies, which this reader only lists.
- `system` settings elsewhere (DNS, FortiGuard, session helpers) are not read.
- VRRP addresses are not added to the model; the interface is listed as not understood.

## Passed over, though they can matter

The report does not mention these. Each one acts on something samewall does not model.

- Large packets: interface `mtu`, `mtu-override`, `tcp-mss`.
- Rates and session counts: `per-ip-shaper`, `traffic-shaper`, shaping profiles, interface bandwidths without SD-WAN.
- Live state: `fail-detect`, `link-down-access`, `bfd`, `link-monitor-exempt`. All links that are not switched off are taken to be up.
- Later packets and replies: `anti-replay`, `firewall-session-dirty`, `deny-tcp-with-icmp`.
- Which source port or pool address a session gets: `fixedport`, port ranges and block sizes of IP pools.
- Which member of an aggregate carries a packet, link speed and media, `macaddr`, `arpforward`, `stp` and `stpforward`.
- Proxy handling: `wanopt`, `webcache`.
- Whether a tunnel comes up: `ike-*` settings.

## Assumptions about FortiOS that were not confirmed on a device

- **Predefined services.** The table (ALL, ALL_TCP, ALL_UDP, ALL_ICMP, PING, HTTP, HTTPS, DNS, SSH, TELNET, SMTP,
  SMB, RDP) is not checked against a published factory listing. A definition in the config always wins.
  No Fortinet page listing the definitions of the other predefined services was found (the admin guide's
  [Services](https://docs.fortinet.com/document/fortigate/7.0.15/administration-guide/713430/services) page and the
  CLI reference give none, and the ports-and-protocols guides list what Fortinet products use, not these objects),
  so none was added: they stay conditions unless the config defines them.
- **Virtual IP traffic matches only policies that name the VIP**, or deny policies with `match-vip`
  ([Fortinet tip](https://community.fortinet.com/t5/FortiGate/Technical-Tip-DENY-Policy-for-Virtual-IP-Firewall-Policy/ta-p/192456)).
- **`match-vip` default:** off in 6.4, 7.0 and 7.2.0 to 7.2.3, on in 7.2.4, 7.4 and 7.6
  ([best practices](https://docs2.fortinet.com/document/fortigate/7.4.0/best-practices/862226)). Other releases: a condition.
  The sources do not say whether any late 7.0 release changed it.
- **A VIP translates only when an enabled policy uses it** (without central NAT), on its `extintf`; `any` means every
  interface.
- **A one-to-one VIP sets the server's outgoing source** when the policy does NAT out of `extintf`; with an IP pool only
  with `nat-source-vip`
  ([Fortinet tip](https://community.fortinet.com/t5/FortiGate/Technical-Tip-How-to-use-VIP-s-External-IP-Address-for-Source/ta-p/189947)).
  With port forwarding and `nat-source-vip`, and in several other combinations, the rule is unread.
- **Central NAT:** the policy's `nat` setting is skipped, and traffic that matches no `central-snat-map` entry is not
  translated ([Central SNAT](https://docs.fortinet.com/document/fortigate/7.4.4/administration-guide/421028/central-snat);
  the second point is inferred). A one-to-one VIP without `nat-source-vip` is left uncertain.
- **Route preference** is distance, then priority (defaults 10 and 1).
- **SD-WAN** is on only with `set status enable`.
