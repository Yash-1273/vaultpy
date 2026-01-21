"""
Database module for VaultPy Password Manager.
Handles SQLite database operations for storing encrypted passwords.
"""

import sqlite3
import os
from typing import Optional, List, Tuple
import crypto


class DatabaseManager:
    """Manages SQLite database operations for password storage."""
    
    def __init__(self, db_path: str = "vaultpy.db"):
        """
        Initialize the database manager.
        
        Args:
            db_path: Path to the SQLite database file
        """
        self.db_path = db_path
        self.conn = None
        self._init_database()
    
    def _init_database(self):
        """Initialize the database and create necessary tables."""
        self.conn = sqlite3.connect(self.db_path)
        self.conn.execute("PRAGMA foreign_keys = ON")
        
        # Create master_password table
        self.conn.execute("""
            CREATE TABLE IF NOT EXISTS master_password (
                id INTEGER PRIMARY KEY,
                password_hash BLOB NOT NULL,
                salt BLOB NOT NULL
            )
        """)
        
        # Create passwords table
        self.conn.execute("""
            CREATE TABLE IF NOT EXISTS passwords (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                service TEXT NOT NULL UNIQUE,
                username TEXT,
                encrypted_password BLOB NOT NULL,
                salt BLOB NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)
        
        self.conn.commit()
    
    def is_master_password_set(self) -> bool:
        """
        Check if master password has been set.
        
        Returns:
            True if master password exists, False otherwise
        """
        cursor = self.conn.execute("SELECT COUNT(*) FROM master_password")
        count = cursor.fetchone()[0]
        return count > 0
    
    def set_master_password(self, crypto_manager: crypto.CryptoManager):
        """
        Set or update the master password.
        
        Args:
            crypto_manager: CryptoManager instance with master password
        """
        password_hash, salt = crypto_manager.hash_master_password()
        
        # Delete existing master password if any
        self.conn.execute("DELETE FROM master_password")
        
        # Insert new master password
        self.conn.execute("""
            INSERT INTO master_password (id, password_hash, salt)
            VALUES (1, ?, ?)
        """, (password_hash, salt))
        
        self.conn.commit()
    
    def verify_master_password(self, crypto_manager: crypto.CryptoManager) -> bool:
        """
        Verify the master password.
        
        Args:
            crypto_manager: CryptoManager instance with master password
            
        Returns:
            True if password is correct, False otherwise
        """
        cursor = self.conn.execute("SELECT password_hash, salt FROM master_password WHERE id = 1")
        result = cursor.fetchone()
        
        if result is None:
            return False
        
        stored_hash, salt = result
        return crypto_manager.verify_master_password(stored_hash, salt)
    
    def add_password(self, service: str, username: str, password: str, crypto_manager: crypto.CryptoManager) -> bool:
        """
        Add or update a password entry.
        
        Args:
            service: Service/website name
            username: Username/email for the service
            password: Plaintext password to encrypt and store
            crypto_manager: CryptoManager instance for encryption
            
        Returns:
            True if successful, False otherwise
        """
        try:
            encrypted_password, salt = crypto_manager.encrypt(password)
            
            # Check if service already exists
            cursor = self.conn.execute("SELECT id FROM passwords WHERE service = ?", (service,))
            existing = cursor.fetchone()
            
            if existing:
                # Update existing entry
                self.conn.execute("""
                    UPDATE passwords
                    SET username = ?, encrypted_password = ?, salt = ?, updated_at = CURRENT_TIMESTAMP
                    WHERE service = ?
                """, (username, encrypted_password, salt, service))
            else:
                # Insert new entry
                self.conn.execute("""
                    INSERT INTO passwords (service, username, encrypted_password, salt)
                    VALUES (?, ?, ?, ?)
                """, (service, username, encrypted_password, salt))
            
            self.conn.commit()
            return True
        except Exception as e:
            print(f"Error adding password: {e}")
            self.conn.rollback()
            return False
    
    def get_password(self, service: str, crypto_manager: crypto.CryptoManager) -> Optional[Tuple[str, str]]:
        """
        Retrieve a password entry.
        
        Args:
            service: Service/website name
            crypto_manager: CryptoManager instance for decryption
            
        Returns:
            Tuple of (username, password) if found, None otherwise
        """
        cursor = self.conn.execute("""
            SELECT username, encrypted_password, salt FROM passwords WHERE service = ?
        """, (service,))
        
        result = cursor.fetchone()
        if result is None:
            return None
        
        username, encrypted_password, salt = result
        try:
            password = crypto_manager.decrypt(encrypted_password, salt)
            return (username, password)
        except Exception as e:
            print(f"Error decrypting password: {e}")
            return None
    
    def list_services(self) -> List[str]:
        """
        List all stored service names.
        
        Returns:
            List of service names
        """
        cursor = self.conn.execute("SELECT service FROM passwords ORDER BY service")
        return [row[0] for row in cursor.fetchall()]
    
    def delete_password(self, service: str) -> bool:
        """
        Delete a password entry.
        
        Args:
            service: Service/website name to delete
            
        Returns:
            True if successful, False otherwise
        """
        cursor = self.conn.execute("DELETE FROM passwords WHERE service = ?", (service,))
        self.conn.commit()
        return cursor.rowcount > 0
    
    def close(self):
        """Close the database connection."""
        if self.conn:
            self.conn.close()
