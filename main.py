"""
Main CLI interface for VaultPy Password Manager.
Provides command-line interface using argparse.
"""

import argparse
import getpass
import sys
import time
import re
import secrets
import string
import threading
import database
import crypto

try:
    import pyperclip
    CLIPBOARD_AVAILABLE = True
except ImportError:
    CLIPBOARD_AVAILABLE = False
    print("Warning: pyperclip not available. Clipboard features will be disabled.")


class VaultPyCLI:
    """Command-line interface for VaultPy Password Manager."""
    
    def __init__(self):
        """Initialize the CLI."""
        self.db_manager = database.DatabaseManager()
    
    def get_master_password(self) -> str:
        """
        Prompt user for master password.
        
        Returns:
            Master password string
        """
        return getpass.getpass("Enter master password: ")
    
    def verify_login(self, master_password: str) -> bool:
        """
        Verify master password and create crypto manager.
        
        Args:
            master_password: The master password to verify
            
        Returns:
            True if password is correct, False otherwise
        """
        crypto_manager = crypto.CryptoManager(master_password)
        
        if not self.db_manager.is_master_password_set():
            print("Master password not set. Setting up new vault...")
            self.db_manager.set_master_password(crypto_manager)
            print("Master password set successfully!")
            return True
        
        if self.db_manager.verify_master_password(crypto_manager):
            print("Login successful!")
            return True
        else:
            print("Incorrect master password!")
            return False
    
    def generate_password(self, length: int = 16, use_symbols: bool = True) -> str:
        """
        Generate a random secure password.
        
        Args:
            length: Length of the password (default: 16)
            use_symbols: Whether to include symbols (default: True)
            
        Returns:
            Generated password string
        """
        characters = string.ascii_letters + string.digits
        if use_symbols:
            characters += "!@#$%^&*()_+-=[]{}|;:,.<>?"
        
        password = ''.join(secrets.choice(characters) for _ in range(length))
        return password
    
    def check_password_strength(self, password: str) -> dict:
        """
        Check password strength using regex patterns.
        
        Args:
            password: Password to check
            
        Returns:
            Dictionary with strength analysis
        """
        analysis = {
            'length': len(password),
            'has_uppercase': bool(re.search(r'[A-Z]', password)),
            'has_lowercase': bool(re.search(r'[a-z]', password)),
            'has_digits': bool(re.search(r'\d', password)),
            'has_symbols': bool(re.search(r'[!@#$%^&*()_+\-=\[\]{}|;:,.<>?]', password)),
            'strength': 'Weak'
        }
        
        score = 0
        if analysis['length'] >= 8:
            score += 1
        if analysis['length'] >= 12:
            score += 1
        if analysis['has_uppercase']:
            score += 1
        if analysis['has_lowercase']:
            score += 1
        if analysis['has_digits']:
            score += 1
        if analysis['has_symbols']:
            score += 1
        
        if score <= 2:
            analysis['strength'] = 'Weak'
        elif score <= 4:
            analysis['strength'] = 'Medium'
        else:
            analysis['strength'] = 'Strong'
        
        return analysis
    
    def copy_to_clipboard(self, text: str, duration: int = 20):
        """
        Copy text to clipboard and clear it after specified duration.
        
        Args:
            text: Text to copy to clipboard
            duration: Duration in seconds before clearing (default: 20)
        """
        if not CLIPBOARD_AVAILABLE:
            print("Clipboard functionality not available. Install pyperclip: pip install pyperclip")
            return
        
        pyperclip.copy(text)
        print(f"Password copied to clipboard. Will be cleared in {duration} seconds...")
        
        def clear_clipboard():
            time.sleep(duration)
            if pyperclip.paste() == text:
                pyperclip.copy("")
                print("Clipboard cleared for security.")
        
        thread = threading.Thread(target=clear_clipboard, daemon=True)
        thread.start()
    
    def cmd_setup(self, args):
        """Handle setup command (initial master password setup)."""
        if self.db_manager.is_master_password_set():
            print("Master password is already set. Use 'login' command instead.")
            return
        
        master_password = getpass.getpass("Set master password: ")
        confirm_password = getpass.getpass("Confirm master password: ")
        
        if master_password != confirm_password:
            print("Passwords do not match!")
            return
        
        crypto_manager = crypto.CryptoManager(master_password)
        self.db_manager.set_master_password(crypto_manager)
        print("Vault setup completed successfully!")
    
    def cmd_login(self, args):
        """Handle login command."""
        master_password = self.get_master_password()
        if not self.verify_login(master_password):
            sys.exit(1)
    
    def cmd_add(self, args):
        """Handle add command."""
        master_password = self.get_master_password()
        if not self.verify_login(master_password):
            sys.exit(1)
        
        crypto_manager = crypto.CryptoManager(master_password)
        
        service = args.service
        username = args.username or input("Username/Email: ")
        password = args.password or getpass.getpass("Password (press Enter to generate): ")
        
        if not password:
            password = self.generate_password(args.length, args.symbols)
            print(f"Generated password: {password}")
            if not args.no_copy:
                self.copy_to_clipboard(password)
        
        if self.db_manager.add_password(service, username, password, crypto_manager):
            print(f"Password saved for {service}!")
        else:
            print(f"Failed to save password for {service}.")
    
    def cmd_get(self, args):
        """Handle get command."""
        master_password = self.get_master_password()
        if not self.verify_login(master_password):
            sys.exit(1)
        
        crypto_manager = crypto.CryptoManager(master_password)
        result = self.db_manager.get_password(args.service, crypto_manager)
        
        if result is None:
            print(f"Password for {args.service} not found.")
            return
        
        username, password = result
        print(f"Service: {args.service}")
        print(f"Username: {username}")
        print(f"Password: {password}")
        
        if args.copy:
            self.copy_to_clipboard(password)
    
    def cmd_list(self, args):
        """Handle list command."""
        master_password = self.get_master_password()
        if not self.verify_login(master_password):
            sys.exit(1)
        
        services = self.db_manager.list_services()
        
        if not services:
            print("No passwords stored.")
            return
        
        print(f"Stored passwords ({len(services)}):")
        for service in services:
            print(f"  - {service}")
    
    def cmd_delete(self, args):
        """Handle delete command."""
        master_password = self.get_master_password()
        if not self.verify_login(master_password):
            sys.exit(1)
        
        if self.db_manager.delete_password(args.service):
            print(f"Password for {args.service} deleted successfully.")
        else:
            print(f"Password for {args.service} not found.")
    
    def cmd_generate(self, args):
        """Handle generate command."""
        password = self.generate_password(args.length, args.symbols)
        print(f"Generated password: {password}")
        
        if args.copy:
            self.copy_to_clipboard(password)
        
        if args.check:
            analysis = self.check_password_strength(password)
            self._print_strength_analysis(analysis)
    
    def cmd_check(self, args):
        """Handle check command."""
        password = args.password or getpass.getpass("Enter password to check: ")
        analysis = self.check_password_strength(password)
        self._print_strength_analysis(analysis)
    
    def _print_strength_analysis(self, analysis: dict):
        """Print password strength analysis."""
        print("\nPassword Strength Analysis:")
        print(f"  Length: {analysis['length']} characters")
        print(f"  Contains uppercase: {'Yes' if analysis['has_uppercase'] else 'No'}")
        print(f"  Contains lowercase: {'Yes' if analysis['has_lowercase'] else 'No'}")
        print(f"  Contains digits: {'Yes' if analysis['has_digits'] else 'No'}")
        print(f"  Contains symbols: {'Yes' if analysis['has_symbols'] else 'No'}")
        print(f"  Strength: {analysis['strength']}")
    
    def run(self):
        """Run the CLI application."""
        parser = argparse.ArgumentParser(
            description='VaultPy - Professional CLI Password Manager',
            formatter_class=argparse.RawDescriptionHelpFormatter
        )
        
        subparsers = parser.add_subparsers(dest='command', help='Available commands')
        
        # Setup command
        setup_parser = subparsers.add_parser('setup', help='Initial setup (set master password)')
        setup_parser.set_defaults(func=self.cmd_setup)
        
        # Login command
        login_parser = subparsers.add_parser('login', help='Login with master password')
        login_parser.set_defaults(func=self.cmd_login)
        
        # Add command
        add_parser = subparsers.add_parser('add', help='Add or update a password')
        add_parser.add_argument('service', help='Service/website name')
        add_parser.add_argument('-u', '--username', help='Username/email')
        add_parser.add_argument('-p', '--password', help='Password (leave empty to generate)')
        add_parser.add_argument('-l', '--length', type=int, default=16, help='Password length for generation (default: 16)')
        add_parser.add_argument('--no-symbols', dest='symbols', action='store_false', help='Exclude symbols from generated password')
        add_parser.add_argument('--no-copy', action='store_true', help='Do not copy generated password to clipboard')
        add_parser.set_defaults(func=self.cmd_add, symbols=True)
        
        # Get command
        get_parser = subparsers.add_parser('get', help='Retrieve a stored password')
        get_parser.add_argument('service', help='Service/website name')
        get_parser.add_argument('-c', '--copy', action='store_true', help='Copy password to clipboard')
        get_parser.set_defaults(func=self.cmd_get)
        
        # List command
        list_parser = subparsers.add_parser('list', help='List all stored services')
        list_parser.set_defaults(func=self.cmd_list)
        
        # Delete command
        delete_parser = subparsers.add_parser('delete', help='Delete a stored password')
        delete_parser.add_argument('service', help='Service/website name')
        delete_parser.set_defaults(func=self.cmd_delete)
        
        # Generate command
        generate_parser = subparsers.add_parser('generate', help='Generate a random password')
        generate_parser.add_argument('-l', '--length', type=int, default=16, help='Password length (default: 16)')
        generate_parser.add_argument('--no-symbols', dest='symbols', action='store_false', help='Exclude symbols')
        generate_parser.add_argument('-c', '--copy', action='store_true', help='Copy to clipboard')
        generate_parser.add_argument('--check', action='store_true', help='Check password strength')
        generate_parser.set_defaults(func=self.cmd_generate, symbols=True)
        
        # Check command
        check_parser = subparsers.add_parser('check', help='Check password strength')
        check_parser.add_argument('-p', '--password', help='Password to check (or enter interactively)')
        check_parser.set_defaults(func=self.cmd_check)
        
        args = parser.parse_args()
        
        if args.command is None:
            parser.print_help()
            return
        
        try:
            args.func(args)
        except KeyboardInterrupt:
            print("\n\nOperation cancelled.")
        except Exception as e:
            print(f"Error: {e}")
            sys.exit(1)
        finally:
            self.db_manager.close()


def main():
    """Entry point for the application."""
    cli = VaultPyCLI()
    cli.run()


if __name__ == '__main__':
    main()
