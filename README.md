<p align="center">
  <img src="assets/senentry.png" alt="senentry mascot" width="220" />
</p>

# senentry

A **GTK4 + libadwaita** pinentry replacement for **GnuPG**, **YubiKey / OpenPGP smartcards**, and **SSH** authentication.
Designed as a replacement for `pinentry-gnome3` with a better interface and maybe more inforamtion.

## Features

- **Modern GTK4 & libadwaita UI**
- **Rich Context & Information Display**:
  - Automatically parses `gpg-agent` descriptions for **YubiKey / Smartcards** (card serial, holder, signature counter), **OpenPGP keys** (identity/email, algorithm & bit length, key ID, creation date, keygrip), and **SSH keys** (SHA256 fingerprint, card serial).
  - Resolves `OPTION owner=<pid>/<uid>/<host>` via `/proc` so you can verify **which application** (`git`, `ssh`, `gpg`, etc.) triggered the prompt.
  - Includes a collapsible **"Full GnuPG details"** section so verbatim `SETDESC` output is always inspectable.
  - Highlights remaining PIN attempts on errors (with an explicit warning on the final attempt before card lock).
  - Live **Caps Lock** warning pill, optional **passphrase quality bar** (`INQUIRE QUALITY`), and **auto-cancel countdown** (`SETTIMEOUT`).
- **Security Hardening**:
  - Disables core dumps (`RLIMIT_CORE = 0`) and `ptrace` attachment (`PR_SET_DUMPABLE = 0`) immediately at process startup.
  - Stores secrets in `SecureString` (`mlock`ed pages + guaranteed `zeroize` on drop + redacted `Debug` + constant-time repeat comparison).
  - Immediately overwrites and clears GTK entry widget buffers when the dialog closes or cancels.
  - Sets `InputHints::PRIVATE | NO_SPELLCHECK | NO_EMOJI` and `InputPurpose::Pin` / `Password` to prevent input method / keyboard learning leaks.
  - Zeroizes Assuan percent-encoded output buffers immediately after writing to `gpg-agent`.
- **Fast Startup & Headless Fallback**:
  - Lazily initializes GTK only when a graphical prompt is actually requested.
  - Automatically falls back to a secure terminal prompt (`termios` echo disabled with RAII restoration) when running without Wayland or X11.
- **Full Assuan Pinentry Protocol**: Supports `GETPIN`, `CONFIRM` (1-, 2-, and 3-button), `MESSAGE`, `SETDESC`, `SETPROMPT`, `SETTITLE`, `SETERROR`, `SETOK`, `SETCANCEL`, `SETNOTOK`, `SETREPEAT`, `SETREPEATERROR`, `SETQUALITYBAR` + `INQUIRE QUALITY`, `SETKEYINFO`, `SETTIMEOUT`, `OPTION`, `GETINFO`, `RESET`, `NOP`, and `BYE`.

## Requirements

- Rust 1.92+ (edition 2024)
- GTK 4 (`gtk4 >= 4.18`)
- libadwaita (`libadwaita-1 >= 1.7`)

## Build & Install

System-wide (`/usr/local/bin/senentry`):

```bash
make
sudo make install
```

Or user-local (`~/.local/bin/senentry`, no `sudo` required):

```bash
make install-user
```

To uninstall:

```bash
sudo make uninstall
# or
make uninstall-user
```

## Configure GnuPG

Edit `~/.gnupg/gpg-agent.conf`:

```conf
pinentry-program /usr/local/bin/senentry
```

Reload `gpg-agent`:

```bash
gpgconf --kill gpg-agent
```

Test with GnuPG:

```bash
echo "GETPIN" | /usr/local/bin/senentry
# or trigger a real gpg-agent prompt:
gpg-connect-agent "GET_PASSPHRASE --data test-cache X Prompt Description" /bye
```

## Preview the UI (`--demo`)

You can preview every dialog variant without touching your real keys:

```bash
senentry --demo yubikey   # Hardware security key / YubiKey PIN prompt
senentry --demo gpg       # OpenPGP secret key passphrase prompt
senentry --demo ssh       # SSH authentication via gpg-agent
senentry --demo error     # Bad PIN with final-attempt warning
senentry --demo repeat    # New passphrase with repeat verification & quality bar
senentry --demo confirm   # 3-button confirmation dialog
```

## Reusable Assuan Library (`assuan-pinentry`)

The Assuan pinentry protocol server, codec, `gpg-agent` context parser, and `SecureString` buffer live in their own UI-agnostic library crate at [`crates/assuan-pinentry`](crates/assuan-pinentry/README.md) with no GTK4/libadwaita dependencies. Other Rust projects can depend on it directly and implement `PinentryFrontend` for any GUI, TUI, or custom backend.

## License

MIT License. See LICENSE
