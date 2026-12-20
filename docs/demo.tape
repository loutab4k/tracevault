# Run from the repository root with tracevault on PATH.
Output dist/demo.gif
Require tracevault

Set Shell "bash"
Set Width 1600
Set Height 900
Set FontSize 20
Set Padding 28
Set Theme "Catppuccin Mocha"
Set TypingSpeed 18ms

Hide
Env HISTFILE "/dev/null"
Type@1ms 'demo=$(mktemp -d /tmp/tracevault-demo.XXXXXXXX) || exit 1'
Enter
Type@1ms 'export HOME="${demo:?}" TRACEVAULT_HOME="$demo/archive"'
Enter
Type@1ms 'set -e; inputs=fixtures/t3-codex-basic/inputs; mkdir -p "$HOME/.t3/userdata"'
Enter
Type@1ms 'cp "$inputs/t3/statev2.sqlite" "$HOME/.t3/userdata/"; cp -R "$inputs/codex" "$HOME/.codex"'
Enter
Type@1ms 'cd "$HOME"; tracevault init >/dev/null; PS1="demo> "; clear'
Enter
Wait+Line /^demo> *$/
Show

Type "tracevault discover --source t3"
Enter
Wait+Line /^demo> *$/
Sleep 1s

Type "tracevault collect --t3-thread t3:fixture-0001 --data-rights own-open"
Enter
Wait+Line /^demo> *$/
Sleep 1.3s

Type "tracevault upload-and-verify 2026-12-03_t3_c7407531"
Enter
Wait+Line /^demo> *$/
Sleep 1.4s

Type "tracevault search TLS"
Enter
Wait+Line /^demo> *$/
Sleep 1.2s

Type "tracevault tui"
Enter
Wait+Screen /Card/
Sleep 1.5s
Tab
Sleep 1.4s
Type "q"
Wait+Line /^demo> *$/

Type "tracevault export --format parquet --output cases.parquet --allow-rights own-open --allow-export"
Enter
Wait+Line /^demo> *$/
Sleep 2s
