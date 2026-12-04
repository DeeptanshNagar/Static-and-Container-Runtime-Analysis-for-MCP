# strace fixtures

These logs are **hand-written** in the output format of
`strace -f -ttt -s 4096 -e trace=openat,connect,execve -o FILE`, because the
machine they were written on had no Linux/Docker. They are not captures.
When Docker is available, add real captures from `scram-out/<server>/trace.log`
next to them (do not replace these: they pin specific edge cases).
