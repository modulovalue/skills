# latouchid-pam

Touch ID for `sudo` that keeps working while the screen is being captured
(DisplayLink dock, screen recording, screen sharing).

## Why this exists

macOS routes `pam_tid.so` through Authorization Services, which raises a
`SecurityAgent` panel. `SecurityAgent` calls `CGSIsScreenWatcherPresent()` before
creating its Touch ID provider and, when the screen is watched, logs:

    Screen is being watched, no Touch ID, Watch or SmartCard support is allowed

and offers a password-only dialog. A dock that drives displays via DisplayLink
captures the screen continuously, so that condition stays true and Touch ID never
appears for `sudo`.

LocalAuthentication itself does not care about the watcher (lock-screen Touch ID
keeps working). This module therefore prompts through `LAContext` directly and
never involves `SecurityAgent`.

## Design

- `latouchid-helper.m` - runs **as the invoking user**, calls the public
  `LAContext evaluatePolicy:` with `LAPolicyDeviceOwnerAuthenticationWithBiometrics`.
  Exit 0 authenticated, 1 refused/unavailable, 2 timed out (30s).
- `pam_la_touchid.c` - plain C PAM module. Resolves the PAM user to a uid, forks,
  drops privileges (`initgroups`/`setgid`/`setuid`), and execs the helper. Plain C
  and an immediate exec, so no Obj-C runtime state crosses the fork. Refuses uid 0.
  Any non-success falls through to the rest of the stack.
- `pamtest.c` - drives the isolated `tidtest` PAM service as root, for validating
  changes without touching `sudo`.

No private SPI is used. Apple's own `pam_tid` targets a uid via a private
LocalAuthentication option (`1019`); dropping privileges avoids needing it.

## Build and install

    clang -fobjc-arc -O2 -o latouchid-helper latouchid-helper.m \
        -framework Foundation -framework LocalAuthentication
    clang -O2 -bundle -o pam_la_touchid.so pam_la_touchid.c -lpam
    clang -O2 -o pamtest pamtest.c -lpam
    sudo sh install.sh

Then add to `/etc/pam.d/sudo_local`, ahead of `pam_tid.so`:

    auth       sufficient     /usr/local/lib/pam/pam_la_touchid.so
    auth       sufficient     pam_tid.so

To also accept a paired Apple Watch, add the `watch` option:

    auth       sufficient     /usr/local/lib/pam/pam_la_touchid.so watch

This uses `LAPolicyDeviceOwnerAuthenticationWithBiometricsOrCompanion` (macOS 15+;
`...OrWatch` on older systems). It also makes the module usable on Macs with no
Touch ID sensor, such as a Mac Studio or Mac mini, where the plain biometrics
policy is never available. Without the option, behavior is unchanged.

## Safety notes

- The module is loaded by setuid-root `sudo`, so both installed files must stay
  `root:wheel` and not group/world writable. `install.sh` sets that.
- Keep a root shell open (`sudo -s`) while editing `sudo_local`. Recovery is
  `cp /etc/pam.d/sudo_local.bak /etc/pam.d/sudo_local`.
- A macOS update may replace `sudo_local` or break the module; rebuild and reinstall.
- `/etc/pam.d/tidtest` is only for `pamtest` and can be deleted.

## Verifying

    log show --last 2m --info --debug --predicate 'process == "latouchid-helper"'

A working `sudo` shows `evaluatePolicy` from `latouchid-helper` followed by
`matchResult: MATCH <uid>` from `biometrickitd`, and no `SecurityAgent` at all.
