"""
Cryptography module for VaultPy Password Manager.
Handles AES-256 encryption, decryption, and PBKDF2 password hashing.
"""

import os
import hashlib
from typing import Tuple
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.backends import default_backend


class CryptoManager:
    """Manages encryption, decryption, and password hashing operations."""
    
    def __init__(self, master_password: str):
        """
        Initialize the crypto manager with a master password.
        
        Args:
            master_password: The master password for encryption/decryption
        """
        self.master_password = master_password.encode('utf-8')
        self.backend = default_backend()
    
    def derive_key(self, salt: bytes) -> bytes:
        """
        Derive an encryption key from the master password using PBKDF2.
        
        Args:
            salt: Salt bytes for key derivation
            
        Returns:
            Derived key (32 bytes for AES-256)
        """
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,  # 256 bits for AES-256
            salt=salt,
            iterations=100000,
            backend=self.backend
        )
        return kdf.derive(self.master_password)
    
    def hash_master_password(self, salt: bytes = None) -> Tuple[bytes, bytes]:
        """
        Hash the master password using PBKDF2 for storage/verification.
        
        Args:
            salt: Optional salt bytes. If None, generates a random salt.
            
        Returns:
            Tuple of (hashed_password, salt)
        """
        if salt is None:
            salt = os.urandom(16)
        
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            iterations=100000,
            backend=self.backend
        )
        hashed = kdf.derive(self.master_password)
        return hashed, salt
    
    def verify_master_password(self, stored_hash: bytes, salt: bytes) -> bool:
        """
        Verify if the master password matches the stored hash.
        
        Args:
            stored_hash: The stored hash to compare against
            salt: The salt used during hashing
            
        Returns:
            True if password matches, False otherwise
        """
        new_hash, _ = self.hash_master_password(salt)
        return new_hash == stored_hash
    
    def encrypt(self, plaintext: str) -> Tuple[bytes, bytes]:
        """
        Encrypt plaintext using AES-256 in CBC mode.
        
        Args:
            plaintext: The text to encrypt
            
        Returns:
            Tuple of (ciphertext, salt)
        """
        # Generate a random salt and IV
        salt = os.urandom(16)
        iv = os.urandom(16)
        
        # Derive encryption key
        key = self.derive_key(salt)
        
        # Create cipher
        cipher = Cipher(
            algorithms.AES(key),
            modes.CBC(iv),
            backend=self.backend
        )
        encryptor = cipher.encryptor()
        
        # Pad plaintext to block size (16 bytes)
        plaintext_bytes = plaintext.encode('utf-8')
        padding_length = 16 - (len(plaintext_bytes) % 16)
        padded_plaintext = plaintext_bytes + bytes([padding_length] * padding_length)
        
        # Encrypt
        ciphertext = encryptor.update(padded_plaintext) + encryptor.finalize()
        
        # Prepend IV to ciphertext
        encrypted_data = iv + ciphertext
        
        return encrypted_data, salt
    
    def decrypt(self, encrypted_data: bytes, salt: bytes) -> str:
        """
        Decrypt ciphertext using AES-256 in CBC mode.
        
        Args:
            encrypted_data: The encrypted data (IV + ciphertext)
            salt: The salt used during encryption
            
        Returns:
            Decrypted plaintext string
        """
        # Extract IV and ciphertext
        iv = encrypted_data[:16]
        ciphertext = encrypted_data[16:]
        
        # Derive decryption key
        key = self.derive_key(salt)
        
        # Create cipher
        cipher = Cipher(
            algorithms.AES(key),
            modes.CBC(iv),
            backend=self.backend
        )
        decryptor = cipher.decryptor()
        
        # Decrypt
        padded_plaintext = decryptor.update(ciphertext) + decryptor.finalize()
        
        # Remove padding
        padding_length = padded_plaintext[-1]
        plaintext = padded_plaintext[:-padding_length]
        
        return plaintext.decode('utf-8')
