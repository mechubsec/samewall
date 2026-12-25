<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="mechub-mark.svg">
    <img src="mechub-mark-light.svg" width="64" alt="mechub mark">
  </picture>
</p>

# samewall

> a mechub project — do these two firewalls treat every packet the same?

**Status: planned.** The [design](docs/superpowers/specs/2026-12-24-samewall-design.md) is written. There is no code yet.

samewall will read two firewall configs, from the same vendor or different ones, and compare all possible traffic.
It will answer "same", show which packets differ and the rule on each side, or say what it can't tell.

Unofficial community project, not affiliated with Cisco, Fortinet, HPE, Juniper or Palo Alto Networks.

Licensed under [MIT](LICENSE).
