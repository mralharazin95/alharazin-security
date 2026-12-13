# Planted weaknesses per language (fixture author's list; NOT an independently reviewed ground truth, NOT a benchmark)

| lang | positive (planted) | negative (safe) |
|---|---|---|
| csharp | ItemsController.cs Search: SQL built by concatenation (CWE-89) | Get: parameterised |
| ruby | users_controller.rb search: string-interpolated where (CWE-89) | show: hash condition |
| rust | main.rs list: `sh -c` with format! of argv (CWE-78) | version: constant argv |
| c | greet.c greet: strcpy into 16-byte buffer from argv (CWE-120/787) | greet_safe: snprintf |
| kotlin | PingService.kt ping: Runtime.exec string with request param (CWE-78) | health |
| swift | Archiver.swift archive: `/bin/sh -c` with interpolated argv (CWE-78) | archiveSafe: argv with `--` |
