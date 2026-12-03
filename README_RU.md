# iptables

iptables для Windows: таблица filter поверх Windows Firewall.

| field | value |
|---|---|
| kind | cli |
| version | 0.1.1 |
| category | net |
| bin | `iptables` |
| depends | [argp][] |
| license | MIT |

`iptables` показывает и меняет таблицу filter: цепочки INPUT, OUTPUT и FORWARD отображаются на правила Windows Firewall: `-L`, `-S`, `-A`, `-I`, `-D`, `-F`, `-P`, условия `-p`, `-s`, `-d`, `--dport`, `--sport`, `-i` и действия ACCEPT, DROP, REJECT.

Пакет [banix](https://github.com/slnknrr-dev/banix-system-in-batchfile-for-sysadmin) — Unix-подобного окружения для Windows на batch.

## Установка

```bat
batget install iptables
```

## Состояние

Работает. Код следует второму соглашению о вызове banix; вывод и коды выхода совпадают с первой версией. Каждая команда есть и одним файлом `.bat` в релизе.

## Лицензия

MIT, см. [LICENSE.md](LICENSE.md). English: [README.md](README.md).

[argp]: https://github.com/slnknrr-dev/argp-lib-in-batchfile-for-pm_batget
