# Skills

A collection of skills built out of real problems on my own machines, written down
so an agent can pick the work back up months later without redoing the
investigation. Each one records what was actually wrong, how it was proven, which
plausible explanations turned out to be dead ends, and the fix that shipped.

They are here because the answers were hard to find anywhere else. Most started as
a stubborn bug with no useful search results, and ended in a system log, a
disassembled binary, or a small piece of code that had to be written from scratch.
If you hit the same wall, this should save you the afternoon it cost me.

Each directory is a self-contained skill: a `SKILL.md` with frontmatter, plus any
source it needs. Drop one into `~/.claude/skills/` to make it available to Claude
Code, or just read it.

## Contents

- [macos-touchid-sudo](macos-touchid-sudo/) - Touch ID stops working for `sudo`
  and every other macOS authorization dialog while anything captures the screen,
  such as a DisplayLink dock. Includes `latouchid-pam`, a PAM module that restores
  it by prompting through LocalAuthentication directly. Because the prompt is ours,
  it also reports who is asking: the process behind the `sudo`, what it is running
  inside, the terminal, the target user, and the full command. Worth having when an
  agent runs `sudo` for you and you want to see what you are approving.

  ![The Touch ID prompt, naming the requester and the command](macos-touchid-sudo/prompt.png)

  A `watch` option also accepts a paired Apple Watch, which makes the module work
  on Macs with no Touch ID sensor, such as a Mac Studio or Mac mini. Thanks to
  [Chris Messina](https://github.com/chrismessina) for contributing it.
