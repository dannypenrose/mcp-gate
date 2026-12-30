# Record with VHS (https://github.com/charmbracelet/vhs):  vhs demo/demo.tape
# Needs mcp-gate installed in the active virtualenv. Produces docs/demo.gif.
Output docs/demo.gif
Set Shell "bash"
Set FontSize 16
Set Width 1100
Set Height 700
Set Padding 20
Set TypingSpeed 40ms

Type "./demo/demo.sh"
Enter
Wait /Allow\?/
Sleep 2s
Type "y"
Enter
Wait /the audit log/
Sleep 6s
