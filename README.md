# VaultPy - Professional CLI Password Manager

A secure, command-line password manager built in pure Python with AES-256 encryption and PBKDF2 key derivation.

## Features

- **AES-256 Encryption**: All passwords are encrypted using industry-standard AES-256 encryption
- **Master Password Protection**: PBKDF2 hashing with 100,000 iterations for secure master password storage
- **SQLite Database**: Local, encrypted storage of all your passwords
- **Random Password Generator**: Generate strong, customizable passwords
- **Clipboard Integration**: Auto-copy passwords with automatic clearing after 20 seconds
- **Password Strength Checker**: Analyze password strength using regex patterns
- **Modular Architecture**: Clean separation of concerns with dedicated modules

## Installation

### Prerequisites

- Python 3.7 or higher
- pip (Python package manager)

### Setup

1. Clone or download this repository
2. Install dependencies:

```bash
pip install -r requirements.txt
```

## Quick Start

### 1. Initial Setup

Set your master password (first time only):

```bash
python main.py setup
```

You'll be prompted to enter and confirm your master password. This password will be used to encrypt and decrypt all stored passwords.

### 2. Add Your First Password

```bash
# Add a password manually
python main.py add github -u your-email@example.com

# Or generate a secure random password
python main.py add github -u your-email@example.com -l 20
```

### 3. Retrieve a Password

```bash
# Display password on screen
python main.py get github

# Copy to clipboard (auto-clears in 20 seconds)
python main.py get github -c
```

## Commands

### `setup`
Initial setup to create your master password.

```bash
python main.py setup
```

### `login`
Verify your master password.

```bash
python main.py login
```

### `add`
Add or update a password entry.

```bash
# Basic usage
python main.py add <service> -u <username>

# With password generation
python main.py add <service> -u <username> -l <length>

# Options:
#   -u, --username    Username/email for the service
#   -p, --password    Password (leave empty to generate)
#   -l, --length      Password length for generation (default: 16)
#   --no-symbols      Exclude symbols from generated password
#   --no-copy         Do not copy generated password to clipboard
```

**Examples:**
```bash
python main.py add github -u user@example.com
python main.py add github -u user@example.com -l 24
python main.py add github -u user@example.com --no-symbols
```

### `get`
Retrieve a stored password.

```bash
python main.py get <service> [-c, --copy]
```

**Examples:**
```bash
python main.py get github
python main.py get github -c  # Copy to clipboard
```

### `list`
List all stored service names.

```bash
python main.py list
```

### `delete`
Delete a stored password.

```bash
python main.py delete <service>
```

**Example:**
```bash
python main.py delete github
```

### `generate`
Generate a random password without storing it.

```bash
python main.py generate [-l, --length <length>] [--no-symbols] [-c, --copy] [--check]
```

**Options:**
- `-l, --length`: Password length (default: 16)
- `--no-symbols`: Exclude symbols
- `-c, --copy`: Copy to clipboard
- `--check`: Check password strength

**Examples:**
```bash
python main.py generate
python main.py generate -l 24 --check -c
python main.py generate --no-symbols
```

### `check`
Check the strength of a password.

```bash
python main.py check [-p, --password <password>]
```

**Examples:**
```bash
python main.py check -p "MyPassword123!"
python main.py check  # Enter password interactively
```

## Security Features

### Encryption
- **Algorithm**: AES-256 in CBC mode
- **Key Derivation**: PBKDF2 with SHA-256, 100,000 iterations
- **Salt**: Random 16-byte salt for each password entry
- **IV**: Random 16-byte initialization vector for each encryption

### Master Password
- Hashed using PBKDF2 with 100,000 iterations
- Never stored in plaintext
- Required for all operations

### Clipboard Security
- Passwords copied to clipboard are automatically cleared after 20 seconds
- Uses a background thread to monitor and clear clipboard

## Project Structure

```
vaultpy/
├── main.py          # CLI interface with argparse
├── crypto.py        # Encryption/decryption and password hashing
├── database.py      # SQLite database operations
├── requirements.txt # Python dependencies
└── vaultpy.db       # SQLite database (created after first use)
```

## Password Strength Criteria

The password strength checker evaluates passwords based on:

- **Length**: Minimum 8 characters (12+ recommended)
- **Uppercase letters**: Contains A-Z
- **Lowercase letters**: Contains a-z
- **Digits**: Contains 0-9
- **Symbols**: Contains special characters (!@#$%^&*()_+-=[]{}|;:,.<>?)

**Strength Levels:**
- **Weak**: 2 or fewer criteria met
- **Medium**: 3-4 criteria met
- **Strong**: 5+ criteria met

## Examples

### Complete Workflow

```bash
# 1. Setup master password
python main.py setup

# 2. Add passwords for multiple services
python main.py add github -u user@example.com -l 20
python main.py add gmail -u user@gmail.com -l 24
python main.py add amazon -u user@example.com

# 3. List all services
python main.py list

# 4. Retrieve a password
python main.py get github -c

# 5. Generate a password for testing
python main.py generate -l 16 --check

# 6. Check password strength
python main.py check -p "MyNewPassword123!"

# 7. Delete a password
python main.py delete amazon
```

## Requirements

- `cryptography >= 41.0.0` - For AES-256 encryption
- `pyperclip >= 1.8.2` - For clipboard operations

## Security Notes

**Important Security Considerations:**

1. **Master Password**: Choose a strong, unique master password. This is the only password you need to remember.
2. **Database File**: The `vaultpy.db` file contains encrypted data. Keep it secure and back it up regularly.
3. **Clipboard**: Be aware that passwords are temporarily stored in your clipboard. The auto-clear feature helps, but be cautious on shared systems.
4. **Backup**: Regularly backup your `vaultpy.db` file to prevent data loss.

## Troubleshooting

### "ModuleNotFoundError: No module named 'cryptography'"
Install dependencies:
```bash
pip install -r requirements.txt
```

### "Clipboard functionality not available"
Install pyperclip:
```bash
pip install pyperclip
```

### "Incorrect master password"
Make sure you're using the correct master password. If forgotten, you'll need to delete `vaultpy.db` and start over (all stored passwords will be lost).

## License

This project is open source and available for personal and educational use.

## Contributing

Contributions are welcome! Please feel free to submit issues or pull requests.

## Author

Built with Python and cryptography best practices.
