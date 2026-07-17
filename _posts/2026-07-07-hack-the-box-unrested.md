---
title: "Hack The Box - Unrested"
date: 2026-07-07 02:52:00 +0530
categories:
  - HackTheBox
  - Machines
tags:
  - Medium
  - zabbix
  - sqli
  - cve-2024-42327
  - Intro-to-Zephyr
---

# User
## Recon

```zsh
PORT      STATE SERVICE        REASON
22/tcp    open  ssh            syn-ack
80/tcp    open  http           syn-ack
10050/tcp open  zabbix-agent   syn-ack
10051/tcp open  zabbix-trapper syn-ack
```

credentials
`matthew:96qzn0h2e1k3`

zabbix version 7.0.0
vulnerable to sqli
CVE-2024-42327

then use copy fail exploit
