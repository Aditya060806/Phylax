# UPX round trip on clean programs

Each static benign program is packed with `upx -9`, then tampered the way IoT malware does (every `UPX!` magic replaced, p_info sizes zeroed). Detection, `repair_upx()` and `upx -d` must give back the original bytes (same SHA256).

| chip | packed by upx | detected as UPX | tampered copy detected | plain unpack exact | repaired unpack exact |
|---|---|---|---|---|---|
| aarch64 | 11/11 | 11 | 11 | 11 | 11 |
| arm | 11/11 | 11 | 11 | 11 | 11 |
| mips | 11/11 | 11 | 11 | 11 | 11 |
| mipsel | 11/11 | 11 | 11 | 11 | 11 |
| ppc | 11/11 | 11 | 11 | 11 | 11 |
| x86 | 11/11 | 11 | 11 | 11 | 11 |
| x86_64 | 11/11 | 11 | 11 | 11 | 11 |
