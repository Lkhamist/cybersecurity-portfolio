# Linux Permissions, Edge-Case Paths & Shell Verification Guide

- **Track:** pwn.college (`Linux Luminarium` foundation) · CompTIA Security+ Domain 4.0
- **Date:** `2026-12-23`
- **Environment:** Isolated local Linux workstation (`/tmp` scratch lab)
- **Skills Demonstrated:** POSIX permissions, octal modes, SUID/SGID awareness, quoting & option-termination (`--`), stream separation, cryptographic/byte-level verification

> **Non-Spoiler Note:** This guide documents transferable Linux systems and security fundamentals using a self-built temporary directory demo. It contains no platform challenge solutions or flags.

---

## 1. Executive Summary

Misunderstood Linux file permissions and unquoted shell expansions cause both real-world security vulnerabilities (such as exposed credentials or privilege escalation paths) and operational errors during incident response. This note demonstrates how to inspect and enforce least-privilege POSIX permissions, handle adversarial or unusual filenames safely, and verify file integrity using independent checks.

---

## 2. POSIX Permission Model & Security Relevance

Every file and directory carries owner (`u`), group (`g`), and other (`o`) bits (`r=4`, `w=2`, `x=1`), plus special execution/directory bits:

| Mode | Symbolic | Security Meaning | Common Use Case |
| --- | --- | --- | --- |
| `600` | `-rw-------` | Owner read/write only; zero group/world access | Private SSH keys, secret config files, credentials |
| `644` | `-rw-r--r--` | Owner write; group and world read-only | Standard public config / documentation |
| `700` | `drwx------` | Owner-only directory traversal and listing | `~/.ssh`, private evidence directories |
| `755` | `drwxr-xr-x` | Owner modify; others execute/traverse | Shared scripts and binaries |
| `4755` | `-rwsr-xr-x` | **SUID** set — executes with file owner's effective UID | High-value privilege escalation audit target |

**Key Audit Principle:** On directories, `x` (execute) controls traversal into the directory, while `r` controls listing filenames. A world-writable directory without the sticky bit (`+t`) lets non-owners delete or replace files they do not own.

---

## 3. Minimal Self-Built Verification Demo

The following isolated lab demonstrates three defensive command-line habits:
1. Using `--` (end-of-options) so filenames beginning with `-` are never misinterpreted as command flags.
2. Quoting filenames containing spaces to prevent word splitting.
3. Enforcing least-privilege mode `600` and verifying both permissions (`stat`) and byte-for-byte integrity (`cmp` and `sha256sum`).

```bash
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
cd "$TMP"

printf 'audit-record-001\n' > --weird-name.txt
printf 'confidential config\n' > "service config.txt"

chmod 600 "service config.txt"
cp -- --weird-name.txt copy-weird.txt

cmp -s -- --weird-name.txt copy-weird.txt && echo "cmp exit=$?: identical"
stat -c '%A %a %n' -- --weird-name.txt "service config.txt"
sha256sum -- --weird-name.txt copy-weird.txt
```

### Observed Output (Verified)

```text
cmp exit=0: identical
-rw-rw-r-- 664 --weird-name.txt
-rw------- 600 service config.txt
9209c8ca9dff6bdbb917265ea9ce7bd8306888b8d8d6b3a8aa8c92a62a8c005b  --weird-name.txt
9209c8ca9dff6bdbb917265ea9ce7bd8306888b8d8d6b3a8aa8c92a62a8c005b  copy-weird.txt
```

---

## 4. Common Misconfigurations & Offensive Perspective

- **Unquoted variables in privileged scripts:** Running `rm -rf $DIR/*` or passing unquoted filenames into `chmod`/`tar` allows argument injection via filenames starting with `-` (e.g., `--checkpoint-action=exec=...`) or unexpected glob expansion.
- **Overly permissive secrets (`644` / `664` on keys or `.env` files):** Any local unprivileged user or compromised service account can read credentials.
- **Misconfigured SUID binaries:** Custom or overly broad SUID-root binaries that invoke relative paths without sanitizing `$PATH` or shell arguments can lead directly to local privilege escalation.

---

## 5. Defensive Hardening & Audit Commands

```bash
# Audit world-writable files (excluding /proc)
find / -xdev -type f -perm -0002 2>/dev/null

# Audit SUID binaries on the local filesystem
find / -xdev -type f -perm -4000 2>/dev/null

# Enforce strict SSH directory and private key permissions
chmod 700 ~/.ssh && chmod 600 ~/.ssh/config
```

### Key Takeaways

- Always pair `chmod` changes with `stat` verification and file transfers with `cmp` or `sha256sum` checks.
- Always double-quote variable expansions (`"$file"`) and use `--` before untrusted or unusual pathnames.
