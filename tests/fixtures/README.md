# strace fixtures

These logs are **hand-written** in the output format of
`strace -f -ttt -s 4096 -e trace=openat,connect,execve -o FILE`, because the
machine they were written on had no Linux/Docker. They are not captures.
When Docker is available, add real captures from `scram-out/<server>/trace.log`
next to them (do not replace these: they pin specific edge cases).

## real/

Real captures from `scram scan` under rootless Docker 29.10.1 on WSL2
(Ubuntu 24.04, strace in `python:3.12-slim`), copied unedited from
`scram-out/<server>/trace.log` and `proxy.log`. Used by
`tests/test_real_traces.py`. In the s3 capture, 127.0.0.11:53 is Docker DNS
and 172.18.0.2:8080 is the proxy sink.
