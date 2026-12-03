# iptables

iptables for Windows: the filter table over Windows Firewall.

| field | value |
|---|---|
| kind | cli |
| version | 0.1.1 |
| category | net |
| bin | `iptables` |
| depends | [argp][] |
| license | MIT |

`iptables` lists and changes the filter table, with chains INPUT, OUTPUT and FORWARD mapped onto Windows Firewall rules: `-L`, `-S`, `-A`, `-I`, `-D`, `-F`, `-P`, matches `-p`, `-s`, `-d`, `--dport`, `--sport`, `-i`, and targets ACCEPT, DROP, REJECT.

A package of [banix](https://github.com/slnknrr-dev/banix-system-in-batchfile-for-sysadmin), a Unix-like userland for Windows written in batch.

## Install

```bat
batget install iptables
```

## Status

Works. The code follows the second banix calling convention; output and exit codes match the first version. Every command also comes as one `.bat` file in the release.

## License

MIT, see [LICENSE.md](LICENSE.md). По-русски: [README_RU.md](README_RU.md).

[argp]: https://github.com/slnknrr-dev/argp-lib-in-batchfile-for-pm_batget
