"""
Database module for SQLite operations.
Handles user storage with username and password_hash.
"""

import sqlite3
from typing import Optional

DATABASE_NAME = "passwords.db"


def get_connection() -> sqlite3.Connection:
    """Create and return a database connection."""
    conn = sqlite3.connect(DATABASE_NAME)
    conn.row_factory = sqlite3.Row
    return conn


def initialize_database() -> None:
    """Create the users table if it doesn't exist."""
    conn = get_connection()
    cursor = conn.cursor()
    
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)
    
    conn.commit()
    conn.close()


def user_exists(username: str) -> bool:
    """Check if a username already exists in the database."""
    conn = get_connection()
    cursor = conn.cursor()
    
    cursor.execute("SELECT 1 FROM users WHERE username = ?", (username,))
    result = cursor.fetchone()
    
    conn.close()
    return result is not None


def create_user(username: str, password_hash: str) -> bool:
    """
    Create a new user with the given username and password hash.
    Returns True if successful, False if username already exists.
    """
    if user_exists(username):
        return False
    
    conn = get_connection()
    cursor = conn.cursor()
    
    try:
        cursor.execute(
            "INSERT INTO users (username, password_hash) VALUES (?, ?)",
            (username, password_hash)
        )
        conn.commit()
        return True
    except sqlite3.IntegrityError:
        return False
    finally:
        conn.close()


def get_password_hash(username: str) -> Optional[str]:
    """
    Retrieve the password hash for a given username.
    Returns None if user doesn't exist.
    """
    conn = get_connection()
    cursor = conn.cursor()
    
    cursor.execute(
        "SELECT password_hash FROM users WHERE username = ?",
        (username,)
    )
    result = cursor.fetchone()
    
    conn.close()
    
    if result:
        return result["password_hash"]
    return None


def update_password_hash(username: str, new_password_hash: str) -> bool:
    """
    Update the password hash for an existing user.
    Returns True if successful, False if user doesn't exist.
    """
    if not user_exists(username):
        return False
    
    conn = get_connection()
    cursor = conn.cursor()
    
    cursor.execute(
        """
        UPDATE users 
        SET password_hash = ?, updated_at = CURRENT_TIMESTAMP 
        WHERE username = ?
        """,
        (new_password_hash, username)
    )
    
    conn.commit()
    conn.close()
    return True


def delete_user(username: str) -> bool:
    """
    Delete a user from the database.
    Returns True if successful, False if user doesn't exist.
    """
    if not user_exists(username):
        return False
    
    conn = get_connection()
    cursor = conn.cursor()
    
    cursor.execute("DELETE FROM users WHERE username = ?", (username,))
    
    conn.commit()
    conn.close()
    return True


def list_users() -> list:
    """Return a list of all usernames (for admin purposes)."""
    conn = get_connection()
    cursor = conn.cursor()
    
    cursor.execute("SELECT username, created_at, updated_at FROM users")
    results = cursor.fetchall()
    
    conn.close()
    return [dict(row) for row in results]
