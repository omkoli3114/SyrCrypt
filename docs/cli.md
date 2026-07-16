# CLI Reference

The `pqc` command-line interface is installed as an entry point when you run `pip install pqc-secure`.

## Global Options

```
pqc [OPTIONS] COMMAND [ARGS]...

Options:
  --version   Show version and exit.
  --help      Show help message and exit.
```

---

## `pqc genkey`

Generate a new ML-KEM-768 keypair.

```bash
pqc genkey [OPTIONS]
```

**Options:**

| Option | Default | Description |
|---|---|---|
| `--output-dir`, `-o` | `.` | Directory to write key files into |
| `--name`, `-n` | `key` | Base name for key files |
| `--verbose`, `-v` | off | Enable debug logging |

**Output files:**
- `<output-dir>/<name>_public.key`
- `<output-dir>/<name>_private.key`

**Example:**
```bash
pqc genkey --output-dir ./keys --name alice
# [pqc] Generating ML-KEM-768 keypair …
# [pqc] ✓ Public key  → keys/alice_public.key
# [pqc] ✓ Private key → keys/alice_private.key
# [pqc] Done. Keep your private key safe!
```

---

## `pqc encrypt`

Encrypt a file into a self-contained `.pqc` container.

```bash
pqc encrypt INPUT_FILE OUTPUT_FILE PUBLIC_KEY [OPTIONS]
```

**Arguments:**

| Argument | Description |
|---|---|
| `INPUT_FILE` | Plaintext file to encrypt (must exist) |
| `OUTPUT_FILE` | Destination `.pqc` file |
| `PUBLIC_KEY` | Recipient's public key file |

**Options:**

| Option | Default | Description |
|---|---|---|
| `--verbose`, `-v` | off | Enable debug logging |

**Example:**
```bash
pqc encrypt secret.txt secret.pqc keys/alice_public.key
# [pqc] Encrypting 'secret.txt' …
# [pqc] ✓ Encrypted → /abs/path/secret.pqc
```

---

## `pqc decrypt`

Decrypt a `.pqc` file using a private key.

```bash
pqc decrypt INPUT_FILE OUTPUT_FILE PRIVATE_KEY [OPTIONS]
```

**Arguments:**

| Argument | Description |
|---|---|
| `INPUT_FILE` | `.pqc` encrypted file (must exist) |
| `OUTPUT_FILE` | Destination for decrypted output |
| `PRIVATE_KEY` | Recipient's private key file |

**Options:**

| Option | Default | Description |
|---|---|---|
| `--verbose`, `-v` | off | Enable debug logging |

**Example:**
```bash
pqc decrypt secret.pqc recovered.txt keys/alice_private.key
# [pqc] Decrypting 'secret.pqc' …
# [pqc] ✓ Decrypted → /abs/path/recovered.txt
```

---

## `pqc rotate`

Rotate the recipient key of a Version 3 `.pqc` file. The underlying ciphertext payload is copied directly without being decrypted or re-encrypted.

```bash
pqc rotate INPUT_FILE OUTPUT_FILE OLD_PRIVATE_KEY NEW_PUBLIC_KEY [OPTIONS]
```

**Arguments:**

| Argument | Description |
|---|---|
| `INPUT_FILE` | Version 3 `.pqc` encrypted file (must exist) |
| `OUTPUT_FILE` | Destination rotated `.pqc` file |
| `OLD_PRIVATE_KEY` | Current recipient's private key file |
| `NEW_PUBLIC_KEY` | New recipient's public key file |

**Options:**

| Option | Default | Description |
|---|---|---|
| `--verbose`, `-v` | off | Enable debug logging |

**Example:**
```bash
pqc rotate secret.pqc rotated.pqc keys/alice_private.key keys/bob_public.key
# [pqc] Rotating key for 'secret.pqc' …
# [pqc] ✓ Rotated -> /abs/path/rotated.pqc
```

---

## Exit Codes

| Code | Meaning |
|---|---|
| `0` | Success |
| `1` | Error (message printed to stderr) |
| `2` | Invalid arguments (Typer validation failure) |
