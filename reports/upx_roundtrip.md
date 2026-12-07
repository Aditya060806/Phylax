# UPX recipe mirror: clean twins of the packed malware

Written by `scripts/pack_benign.py`. Each packed malware file has one clean twin on the same chip, packed with the same official UPX release, method and level and edited to the same tampering, magic, `$Id`/banner state and `UPX!` count (recipe fields in `scripts/upx_recipe.py`). *Plain unpack* checks that `upx -d` on the untampered packed file gives the program back (same SHA256); *repaired unpack* checks that `repair_upx()` and `upx -d` give it back from the edited twin, for recipes that keep the PackHeader. Recipes without a PackHeader at the end of the file cannot be repaired, like their malware originals.

| chip | packed malware | clean twins | same recipe | same `UPX!` count | detected as the malware | plain unpack exact | keep the PackHeader | repaired unpack exact | no PackHeader (not repairable) |
|---|---|---|---|---|---|---|---|---|---|
| aarch64 | 7 | 7 | 7 | 7 | 7 | 7 | 7 | 7 | 0 |
| arm | 12 | 12 | 12 | 12 | 12 | 12 | 12 | 12 | 0 |
| mips | 15 | 15 | 15 | 15 | 15 | 15 | 4 | 4 | 11 |
| mipsel | 15 | 15 | 15 | 15 | 15 | 15 | 9 | 9 | 6 |
| ppc | 9 | 9 | 9 | 9 | 9 | 9 | 9 | 9 | 0 |
| x86 | 9 | 9 | 9 | 9 | 9 | 9 | 9 | 9 | 0 |
| x86_64 | 12 | 12 | 12 | 11 | 12 | 12 | 12 | 12 | 0 |
| **total** | 79 | 79 | 79 | 78 | 79 | 79 | 62 | 62 | 17 |

UPX release per twin, and what chose it:

- UPX 3.91: 1 ($Id)
- UPX 3.94: 12 ($Id)
- UPX 3.94: 12 (nearest loader)
- UPX 3.95: 2 ($Id)
- UPX 3.95: 15 (identical loader)
- UPX 3.95: 5 (nearest loader)
- UPX 3.96: 3 ($Id)
- UPX 3.96: 2 (nearest loader)
- UPX 4.22: 14 ($Id)
- UPX 4.24: 5 ($Id)
- UPX 5.02: 8 ($Id)

## Twins

| chip | malware | family | malware recipe | UPX | options | clean program | edits | residual |
|---|---|---|---|---|---|---|---|---|
| aarch64 | 18a80192a588 | gafgyt | 5.02, l_info v14, PH 14/10, magic 55505821, p_info zeroed False, banner True, UPX! x3 | 5.02 | --lzma --best | mksh__mksh | - | - |
| aarch64 | 60bd55de5316 | gafgyt | 5.02, l_info v14, PH 14/10, magic 55505821, p_info zeroed False, banner True, UPX! x3 | 5.02 | --lzma --best | mksh__lksh | - | - |
| aarch64 | 73adcaa30bfc | tsunami | 4.22, l_info v14, PH 2/8, magic 55505821, p_info zeroed False, banner True, UPX! x3 | 4.22 | --nrv2b -8 | mongoose__mongoose | - | loader size 2812 vs 2856 |
| aarch64 | 8a747bf30ed3 | gafgyt | 4.22, l_info v14, PH 8/9, magic 55505821, p_info zeroed False, banner True, UPX! x3 | 4.22 | --nrv2e -9 | rosetta-aarch64.elf | - | loader size 2868 vs 2908 |
| aarch64 | a9b07a1e0dfe | gafgyt | 5.02, l_info v14, PH 14/10, magic 55505821, p_info zeroed False, banner True, UPX! x3 | 5.02 | --lzma --best | civetweb__civetweb | - | - |
| aarch64 | c5b216241613 | gafgyt | 4.22, l_info v14, PH 8/9, magic 55505821, p_info zeroed False, banner True, UPX! x3 | 4.22 | --nrv2e -9 | toybox__toybox | - | loader size 2868 vs 2908 |
| aarch64 | e5e16639ec6e | gafgyt | 5.02, l_info v14, PH 14/10, magic 55505821, p_info zeroed False, banner True, UPX! x3 | 5.02 | --lzma --best | darkhttpd__darkhttpd | - | loader size 4984 vs 4980 |
| arm | 1414d6722569 | mirai | 3.95, l_info v13, PH 14/10, magic 55505821, p_info zeroed False, banner True, UPX! x3 | 3.95 | --lzma --best | mksh__mksh | - | loader size 4628 vs 4624 |
| arm | 57d91bb5b6e0 | tsunami | none, l_info v13, PH 9/7, magic 0a000000, p_info zeroed False, banner False, UPX! x1 | 3.95 | --nrv2e -7 | busybox-static__busybox | "$Id" zeroed; "$Info" banner zeroed; magic -> 0a000000 at l_info and in the last 128 bytes | loader size 2540 vs 2328 |
| arm | 603afdd045f8 | gafgyt | 5.02, l_info v14, PH 14/10, magic 55505821, p_info zeroed False, banner True, UPX! x4 | 5.02 | --lzma --best | mksh__lksh | - | loader size 5716 vs 5720 |
| arm | 6730eb04edf4 | tsunami | none, l_info v13, PH 9/7, magic 0a000000, p_info zeroed False, banner False, UPX! x1 | 3.95 | --nrv2e -7 | e2fsck-static__e2fsck.static | "$Id" zeroed; "$Info" banner zeroed; magic -> 0a000000 at l_info and in the last 128 bytes | loader size 2540 vs 2328 |
| arm | 79d916f87e4c | mirai | 3.94, l_info v13, PH 14/10, magic 55505821, p_info zeroed False, banner True, UPX! x3 | 3.94 | --lzma --best | microsocks__microsocks | - | loader size 4616 vs 4552 |
| arm | 9e34ec1ea82a | gafgyt | 4.22, l_info v14, PH 14/10, magic 55505821, p_info zeroed False, banner True, UPX! x3 | 4.22 | --lzma --best | lua__lua | - | loader size 4716 vs 4720 |
| arm | ace33b0ff620 | gafgyt | none, l_info v13, PH 14/8, magic 55505821, p_info zeroed False, banner False, UPX! x3 | 3.95 | --lzma -8 | civetweb__civetweb | "$Id" zeroed; "$Info" banner zeroed | loader size 4628 vs 4684 |
| arm | aebc7d622eae | tsunami | none, l_info v13, PH 9/7, magic 0a000000, p_info zeroed False, banner False, UPX! x1 | 3.95 | --nrv2e -7 | zsh-static__zsh-static | "$Id" zeroed; "$Info" banner zeroed; magic -> 0a000000 at l_info and in the last 128 bytes | loader size 2540 vs 2328 |
| arm | b2f0e2ebfa93 | mirai | 3.94, l_info v13, PH 14/10, magic 55505821, p_info zeroed False, banner True, UPX! x3 | 3.94 | --lzma --best | mongoose__mongoose | - | - |
| arm | bfab96ba9cc0 | tsunami | none, l_info v13, PH 9/7, magic 0a000000, p_info zeroed False, banner False, UPX! x1 | 3.95 | --nrv2e -7 | bash-static__bash-static | "$Id" zeroed; "$Info" banner zeroed; magic -> 0a000000 at l_info and in the last 128 bytes | loader size 2544 vs 2332 |
| arm | c266be3ac158 | mirai | 3.94, l_info v13, PH 14/10, magic 55505821, p_info zeroed False, banner True, UPX! x3 | 3.94 | --lzma --best | tcptunnel__tcptunnel | - | loader size 4616 vs 4556 |
| arm | cd22d7a8e1ff | tsunami | none, l_info v13, PH 3/8, magic 0a000000, p_info zeroed False, banner False, UPX! x1 | 3.94 | --nrv2b -8 | redir__redir | "$Id" zeroed; "$Info" banner zeroed; magic -> 0a000000 at l_info and in the last 128 bytes | loader size 2456 vs 2196 |
| mips | 1027ce1539f0 | mozi | none, l_info v13, PH none/none, magic 55505821, p_info zeroed True, banner False, UPX! x1 | 3.95 | --nrv2b -9 | lua__lua | "$Id" zeroed; "$Info" banner zeroed; p_info sizes zeroed; PackHeader zeroed; 1 more b'UPX!' zeroed | malware cut short: 56,160 of 135,410 bytes; twin complete |
| mips | 124089b38eef | mozi | none, l_info v13, PH none/none, magic 55505821, p_info zeroed True, banner False, UPX! x1 | 3.95 | --nrv2b -9 | chkrootkit__strings-static | "$Id" zeroed; "$Info" banner zeroed; p_info sizes zeroed; PackHeader zeroed; 1 more b'UPX!' zeroed | malware cut short: 11,265 of 135,410 bytes; twin complete |
| mips | 184dba33e232 | tsunami | none, l_info v13, PH 2/8, magic 0a000000, p_info zeroed False, banner False, UPX! x0 | 3.94 | --nrv2b -8 | darkhttpd__darkhttpd | "$Id" zeroed; "$Info" banner zeroed; magic -> 0a000000 at l_info and in the last 128 bytes | loader size 2464 vs 2392 |
| mips | 2458d6a12fe1 | mozi | none, l_info v13, PH none/none, magic 55505821, p_info zeroed True, banner False, UPX! x1 | 3.95 | --nrv2b -9 | sash__sash | "$Id" zeroed; "$Info" banner zeroed; p_info sizes zeroed; PackHeader zeroed; 1 more b'UPX!' zeroed | malware cut short: 50,400 of 135,106 bytes; twin complete |
| mips | 256c7b398db7 | mozi | none, l_info v13, PH none/none, magic 55505821, p_info zeroed True, banner False, UPX! x1 | 3.95 | --nrv2b -9 | cdebootstrap-static__cdebootstrap-static | "$Id" zeroed; "$Info" banner zeroed; p_info sizes zeroed; PackHeader zeroed; 1 more b'UPX!' zeroed | malware cut short: 38,880 of 135,106 bytes; twin complete |
| mips | 2b5950851cbf | mirai | none, l_info v13, PH none/none, magic 55505821, p_info zeroed True, banner False, UPX! x1 | 3.94 | --nrv2e -9 | mksh__mksh | "$Id" zeroed; "$Info" banner zeroed; p_info sizes zeroed; PackHeader zeroed; 1 more b'UPX!' zeroed | malware cut short: 15,168 of 93,915 bytes; twin complete; loader size 2512 vs 2528 |
| mips | 573cfbdfcf21 | mozi | none, l_info v13, PH none/none, magic 55505821, p_info zeroed True, banner False, UPX! x1 | 3.95 | --nrv2b -9 | microsocks__microsocks | "$Id" zeroed; "$Info" banner zeroed; p_info sizes zeroed; PackHeader zeroed; 1 more b'UPX!' zeroed | malware cut short: 99,936 of 132,514 bytes; twin complete |
| mips | 5e010211d991 | mozi | none, l_info v13, PH none/none, magic 55505821, p_info zeroed True, banner False, UPX! x1 | 3.95 | --nrv2b -9 | masscan__masscan | "$Id" zeroed; "$Info" banner zeroed; p_info sizes zeroed; PackHeader zeroed; 1 more b'UPX!' zeroed | malware cut short: 22,068 of 135,410 bytes; twin complete |
| mips | 6e447ac15957 | gafgyt | 3.94, l_info v13, PH 14/10, magic 55505821, p_info zeroed False, banner True, UPX! x3 | 3.94 | --lzma --best | tcptunnel__tcptunnel | - | loader size 4968 vs 4964 |
| mips | 7c9c63eb3564 | mozi | none, l_info v13, PH none/none, magic 55505821, p_info zeroed True, banner False, UPX! x1 | 3.95 | --nrv2b -9 | toybox__toybox | "$Id" zeroed; "$Info" banner zeroed; p_info sizes zeroed; PackHeader zeroed; 1 more b'UPX!' zeroed | malware cut short: 112,320 of 135,106 bytes; twin complete |
| mips | ac570d51b9e1 | mozi | none, l_info v13, PH none/none, magic 55505821, p_info zeroed True, banner False, UPX! x1 | 3.95 | --nrv2b -9 | syscall_probe-mips.elf | "$Id" zeroed; "$Info" banner zeroed; p_info sizes zeroed; PackHeader zeroed; 1 more b'UPX!' zeroed | malware cut short: 52,744 of 132,514 bytes; twin complete; loader size 2644 vs 2648 |
| mips | b359c456029a | mozi | none, l_info v13, PH none/none, magic 55505821, p_info zeroed True, banner False, UPX! x1 | 3.95 | --nrv2b -9 | redir__redir | "$Id" zeroed; "$Info" banner zeroed; p_info sizes zeroed; PackHeader zeroed; 1 more b'UPX!' zeroed | malware cut short: 15,928 of 135,410 bytes; twin complete |
| mips | b9208f62f537 | mirai | 4.24, l_info v14, PH 14/8, magic 55505821, p_info zeroed False, banner True, UPX! x3 | 4.24 | --lzma -8 | mksh__lksh | - | loader size 5200 vs 5196 |
| mips | cb5c5d925895 | mozi | 3.95, l_info v13, PH none/none, magic 55505821, p_info zeroed True, banner True, UPX! x3 | 3.95 | --nrv2b -9 | civetweb__civetweb | p_info sizes zeroed; 63952 zero bytes appended after the PackHeader | loader size 2644 vs 2648 |
| mips | f5c6a753f0c7 | gafgyt | 4.22, l_info v14, PH 14/10, magic 55505821, p_info zeroed False, banner True, UPX! x3 | 4.22 | --lzma --best | mongoose__mongoose | - | loader size 5176 vs 5172 |
| mipsel | 154466006bb6 | mirai | none, l_info v13, PH none/none, magic 55505821, p_info zeroed True, banner False, UPX! x1 | 3.95 | --nrv2b -8 | civetweb__civetweb | "$Id" zeroed; "$Info" banner zeroed; p_info sizes zeroed; PackHeader zeroed; 1 more b'UPX!' zeroed | malware cut short: 59,136 of 137,110 bytes; twin complete; loader size 2612 vs 2608 |
| mipsel | 25316823b17a | mozi | none, l_info v13, PH none/none, magic 55505821, p_info zeroed True, banner False, UPX! x1 | 3.95 | --nrv2b -8 | lua__lua | "$Id" zeroed; "$Info" banner zeroed; p_info sizes zeroed; PackHeader zeroed; 1 more b'UPX!' zeroed | malware cut short: 43,956 of 137,110 bytes; twin complete; loader size 2612 vs 2608 |
| mipsel | 29a5bdb7206c | mozi | none, l_info v13, PH none/none, magic 55505821, p_info zeroed True, banner False, UPX! x1 | 3.95 | --nrv2b -8 | chkrootkit__strings-static | "$Id" zeroed; "$Info" banner zeroed; p_info sizes zeroed; PackHeader zeroed; 1 more b'UPX!' zeroed | malware cut short: 130,304 of 137,110 bytes; twin complete; loader size 2612 vs 2608 |
| mipsel | 2dbf6286f00b | mirai | 3.94, l_info v13, PH 14/10, magic 55505821, p_info zeroed False, banner True, UPX! x3 | 3.94 | --lzma --best | mongoose__mongoose | - | loader size 4960 vs 4964 |
| mipsel | 3973c4c53231 | gafgyt | 4.22, l_info v14, PH 14/10, magic 55505821, p_info zeroed False, banner True, UPX! x3 | 4.22 | --lzma --best | mksh__lksh | - | loader size 5172 vs 5176 |
| mipsel | 41b539ddf231 | mirai | 4.24, l_info v14, PH 8/9, magic 55505821, p_info zeroed False, banner True, UPX! x3 | 4.24 | --nrv2e -9 | masscan__masscan | - | loader size 2724 vs 2788 |
| mipsel | 4ba1406c408a | mirai | 3.94, l_info v13, PH 14/10, magic 55505821, p_info zeroed False, banner True, UPX! x3 | 3.94 | --lzma --best | tcptunnel__tcptunnel | - | - |
| mipsel | 5df7f0a214a5 | mozi | none, l_info v13, PH none/none, magic 55505821, p_info zeroed True, banner False, UPX! x1 | 3.95 | --nrv2b -8 | toybox__toybox | "$Id" zeroed; "$Info" banner zeroed; p_info sizes zeroed; PackHeader zeroed; 1 more b'UPX!' zeroed | malware cut short: 26,280 of 137,110 bytes; twin complete; loader size 2612 vs 2608 |
| mipsel | 7651345acd77 | tsunami | none, l_info v13, PH 2/8, magic 0a000000, p_info zeroed False, banner False, UPX! x0 | 3.94 | --nrv2b -8 | darkhttpd__darkhttpd | "$Id" zeroed; "$Info" banner zeroed; magic -> 0a000000 at l_info and in the last 128 bytes | loader size 2420 vs 2348 |
| mipsel | 819033ec89a3 | mirai | 3.94, l_info v13, PH 14/10, magic 55505821, p_info zeroed False, banner True, UPX! x3 | 3.94 | --lzma --best | mksh__mksh | - | loader size 4960 vs 4964 |
| mipsel | 934586673c04 | gafgyt | 4.22, l_info v14, PH 14/10, magic 55505821, p_info zeroed False, banner True, UPX! x3 | 4.22 | --lzma --best | microsocks__microsocks | - | loader size 5176 vs 5172 |
| mipsel | ad7d3dddba17 | mirai | 4.24, l_info v14, PH 8/9, magic 55505821, p_info zeroed False, banner True, UPX! x3 | 4.24 | --nrv2e -9 | rosetta-mipsel.elf | - | loader size 2728 vs 2792 |
| mipsel | be110eb4352d | mozi | none, l_info v13, PH none/none, magic 55505821, p_info zeroed True, banner False, UPX! x1 | 3.95 | --nrv2b -8 | syscall_probe-mipsel.elf | "$Id" zeroed; "$Info" banner zeroed; p_info sizes zeroed; PackHeader zeroed; 1 more b'UPX!' zeroed | malware cut short: 96,228 of 137,110 bytes; twin complete; loader size 2612 vs 2608 |
| mipsel | db9d54bcb0fe | mozi | none, l_info v13, PH none/none, magic 55505821, p_info zeroed True, banner False, UPX! x1 | 3.95 | --nrv2b -8 | sash__sash | "$Id" zeroed; "$Info" banner zeroed; p_info sizes zeroed; PackHeader zeroed; 1 more b'UPX!' zeroed | malware cut short: 16,060 of 137,110 bytes; twin complete; loader size 2612 vs 2608 |
| mipsel | e0bc7ca2ad04 | mirai | none, l_info v13, PH 14/10, magic f596a4b5, p_info zeroed False, banner False, UPX! x0 | 3.94 | --lzma --best | redir__redir | "$Id" zeroed; "$Info" banner zeroed; magic -> f596a4b5 at l_info and in the last 128 bytes | loader size 4960 vs 4760 |
| ppc | 1acd4655f64a | gafgyt | none, l_info v13, PH 14/10, magic 59545399, p_info zeroed False, banner False, UPX! x0 | 3.96 | --lzma --best | civetweb__civetweb | "$Id" zeroed; banner zeroed (keeping "$Info: "); magic -> 59545399 at l_info and in the last 128 bytes | loader size 5108 vs 4928 |
| ppc | 5fa4d1b124b9 | gafgyt | 3.96, l_info v13, PH 14/10, magic 55505821, p_info zeroed False, banner True, UPX! x3 | 3.96 | --lzma --best | mongoose__mongoose | - | - |
| ppc | 9b77adf1e4cc | gafgyt | 3.96, l_info v13, PH 14/10, magic 55505821, p_info zeroed False, banner True, UPX! x3 | 3.96 | --lzma --best | mksh__lksh | - | loader size 5108 vs 5112 |
| ppc | a3b6a14830d4 | gafgyt | 4.22, l_info v14, PH 14/10, magic 55505821, p_info zeroed False, banner True, UPX! x3 | 4.22 | --lzma --best | darkhttpd__darkhttpd | - | - |
| ppc | c36d5a5028e6 | mirai | 3.94, l_info v13, PH 14/10, magic 55505821, p_info zeroed False, banner True, UPX! x3 | 3.94 | --lzma --best | tcptunnel__tcptunnel | - | - |
| ppc | c513035606bf | gafgyt | none, l_info v13, PH 14/10, magic 59545399, p_info zeroed False, banner False, UPX! x0 | 3.96 | --lzma --best | lua__lua | "$Id" zeroed; banner zeroed (keeping "$Info: "); magic -> 59545399 at l_info and in the last 128 bytes | loader size 5112 vs 4932 |
| ppc | c72991879a9a | mirai | 3.94, l_info v13, PH 14/10, magic 55505821, p_info zeroed False, banner True, UPX! x3 | 3.94 | --lzma --best | redir__redir | - | loader size 4596 vs 4592 |
| ppc | f5f10c1ce744 | gafgyt | 4.22, l_info v14, PH 14/10, magic 55505821, p_info zeroed False, banner True, UPX! x3 | 4.22 | --lzma --best | mksh__mksh-static | - | - |
| ppc | fa94e79e7b8a | gafgyt | 4.24, l_info v14, PH 14/10, magic 55505821, p_info zeroed False, banner True, UPX! x3 | 4.24 | --lzma --best | microsocks__microsocks | - | - |
| x86 | 2446085f7621 | gafgyt | 5.02, l_info v14, PH 14/10, magic 55505821, p_info zeroed False, banner True, UPX! x4 | 5.02 | --lzma --best | mongoose__mongoose | - | - |
| x86 | 3e16c3bc3918 | tsunami | none, l_info v13, PH 2/8, magic 0a000000, p_info zeroed False, banner False, UPX! x1 | 3.94 | --nrv2b -8 | redir__redir | "$Id" zeroed; "$Info" banner zeroed; magic -> 0a000000 at l_info and in the last 128 bytes | loader size 1968 vs 1924 |
| x86 | 436b02f5ec15 | mirai | 3.94, l_info v13, PH 14/10, magic 55505821, p_info zeroed False, banner True, UPX! x3 | 3.94 | --lzma --best | civetweb__civetweb | - | loader size 4536 vs 4608 |
| x86 | 4709e4a110cd | gafgyt | 4.22, l_info v14, PH 14/10, magic 55505821, p_info zeroed False, banner True, UPX! x3 | 4.22 | --lzma --best | mksh__lksh | - | loader size 4844 vs 4840 |
| x86 | 7d22fabcc989 | tsunami | none, l_info v13, PH 2/8, magic 0a000000, p_info zeroed False, banner False, UPX! x1 | 3.94 | --nrv2b -8 | darkhttpd__darkhttpd | "$Id" zeroed; "$Info" banner zeroed; magic -> 0a000000 at l_info and in the last 128 bytes | loader size 1964 vs 1928 |
| x86 | 86947b00a3d6 | tsunami | none, l_info v13, PH 2/8, magic 0a000000, p_info zeroed False, banner False, UPX! x1 | 3.94 | --nrv2b -8 | tcptunnel__tcptunnel | "$Id" zeroed; "$Info" banner zeroed; magic -> 0a000000 at l_info and in the last 128 bytes | loader size 1968 vs 1928 |
| x86 | a2d67291d87f | tsunami | none, l_info v13, PH 2/8, magic 0a000000, p_info zeroed False, banner False, UPX! x1 | 3.94 | --nrv2b -8 | microsocks__microsocks | "$Id" zeroed; "$Info" banner zeroed; magic -> 0a000000 at l_info and in the last 128 bytes | loader size 1964 vs 1928 |
| x86 | e6cd0333564d | gafgyt | 4.22, l_info v14, PH 14/10, magic 55505821, p_info zeroed False, banner True, UPX! x3 | 4.22 | --lzma --best | chkrootkit__strings-static | - | - |
| x86 | f5b333f6fca9 | gafgyt | 3.96, l_info v13, PH 14/10, magic 55505821, p_info zeroed False, banner True, UPX! x3 | 3.96 | --lzma --best | mksh__mksh | - | loader size 4840 vs 4844 |
| x86_64 | 0d762c8cbba5 | tsunami | none, l_info v13, PH 2/8, magic 0a000000, p_info zeroed False, banner False, UPX! x1 | 3.94 | --nrv2b -8 | lua__lua | "$Id" zeroed; "$Info" banner zeroed; magic -> 0a000000 at l_info and in the last 128 bytes | loader size 2036 vs 1904 |
| x86_64 | 29a83b42da80 | gafgyt | 4.22, l_info v14, PH 8/9, magic 55505821, p_info zeroed False, banner True, UPX! x4 | 4.22 | --nrv2e -9 | sash__sash | - | loader size 2792 vs 2812 |
| x86_64 | 43f18b1026da | gafgyt | 3.94, l_info v13, PH 2/10, magic 55505821, p_info zeroed False, banner True, UPX! x4 | 3.94 | --nrv2b --best | mksh__lksh | - | loader size 2036 vs 2040 |
| x86_64 | 5c0ff968f682 | mirai | 4.22, l_info v14, PH 14/10, magic 55505821, p_info zeroed False, banner True, UPX! x3 | 4.22 | --lzma --best | masscan__masscan | - | loader size 5124 vs 5108 |
| x86_64 | 5d554744663f | gafgyt | 5.02, l_info v14, PH 14/10, magic 55505821, p_info zeroed False, banner True, UPX! x4 | 5.02 | --lzma --best | redir__redir | - | - |
| x86_64 | 60ad5f143a08 | gafgyt | 5.02, l_info v14, PH 14/10, magic 55505821, p_info zeroed False, banner True, UPX! x4 | 5.02 | --lzma --best | mongoose__mongoose | - | loader size 4324 vs 4320 |
| x86_64 | 6edad75390dd | gafgyt | 4.24, l_info v14, PH 14/10, magic 55505821, p_info zeroed False, banner True, UPX! x3 | 4.24 | --lzma --best | darkhttpd__darkhttpd | - | - |
| x86_64 | 8013e0ee0865 | gafgyt | 3.94, l_info v13, PH 14/10, magic 55505821, p_info zeroed False, banner True, UPX! x3 | 3.94 | --lzma --best | microsocks__microsocks | - | loader size 4436 vs 4440 |
| x86_64 | 97e77ff43a11 | tsunami | 4.22, l_info v14, PH 2/10, magic 55505821, p_info zeroed False, banner True, UPX! x4 | 4.22 | --nrv2b --best | tcptunnel__tcptunnel | - | loader size 2752 vs 2776 |
| x86_64 | 9e28f9422628 | tsunami | none, l_info v13, PH 2/8, magic 0a000000, p_info zeroed False, banner False, UPX! x1 | 3.94 | --nrv2b -8 | civetweb__civetweb | "$Id" zeroed; "$Info" banner zeroed; magic -> 0a000000 at l_info and in the last 128 bytes | loader size 2040 vs 1900 |
| x86_64 | a7682d1edc81 | tsunami | none, l_info v13, PH 2/8, magic 0a000000, p_info zeroed False, banner False, UPX! x1 | 3.94 | --nrv2b -8 | rosetta-x86_64.elf | "$Id" zeroed; "$Info" banner zeroed; magic -> 0a000000 at l_info and in the last 128 bytes | loader size 2036 vs 1900 |
| x86_64 | c64e3449987c | tsunami | 3.91, l_info v13, PH 2/8, magic 55505821, p_info zeroed False, banner True, UPX! x4 | 3.91 | --nrv2b -8 | toybox__toybox | - | loader size 2016 vs 2036; upx_count 3 vs 4 |

## Closer programs passed over

Programs nearer in size to the malware that were not used for its twin, and why:

- mips 2458d6a12fe1 (UPX 3.95 --nrv2b -9): 1 upx could not pack it
- mips 256c7b398db7 (UPX 3.95 --nrv2b -9): 1 upx could not pack it
- mips 573cfbdfcf21 (UPX 3.95 --nrv2b -9): 1 upx could not pack it
- mips 7c9c63eb3564 (UPX 3.95 --nrv2b -9): 1 upx could not pack it
- mips ac570d51b9e1 (UPX 3.95 --nrv2b -9): 1 upx could not pack it
- mips b359c456029a (UPX 3.95 --nrv2b -9): 1 upx could not pack it
- x86 e6cd0333564d (UPX 4.22 --lzma --best): 7 `upx -d` fails, repair + `upx -d` fails
- x86 f5b333f6fca9 (UPX 3.96 --lzma --best): 3 `upx -d` fails, repair + `upx -d` fails
- x86_64 0d762c8cbba5 (UPX 3.94 --nrv2b -8): 1 upx could not pack it
- x86_64 9e28f9422628 (UPX 3.94 --nrv2b -8): 1 upx could not pack it
- x86_64 a7682d1edc81 (UPX 3.94 --nrv2b -8): 1 repair + `upx -d` fails, 1 upx could not pack it
- x86_64 c64e3449987c (UPX 3.91 --nrv2b -8): 20 upx could not pack it
