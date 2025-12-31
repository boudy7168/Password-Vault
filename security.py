"""
Security module for password hashing and verification.
Uses Argon2 algorithm via argon2-cffi library.
"""

from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError, VerificationError, InvalidHashError


# Initialize the password hasher with default secure parameters
# Argon2 automatically generates and embeds a unique salt for each hash
ph = PasswordHasher()


def hash_password(password: str) -> str:
    """
    Hash a password using Argon2id algorithm.
    
    The argon2-cffi library automatically:
    - Generates a cryptographically secure random salt
    - Embeds the salt in the resulting hash string
    
    Args:
        password: The plaintext password to hash
        
    Returns:
        The Argon2 hash string containing the algorithm parameters,
        salt, and hash all encoded together
    """
    return ph.hash(password)


def verify_password(password: str, password_hash: str) -> bool:
    """
    Verify a password against a stored Argon2 hash.
    
    The salt is automatically extracted from the hash string
    and used for verification.
    
    Args:
        password: The plaintext password to verify
        password_hash: The stored Argon2 hash string
        
    Returns:
        True if the password matches, False otherwise
    """
    try:
        ph.verify(password_hash, password)
        return True
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def check_needs_rehash(password_hash: str) -> bool:
    """
    Check if a password hash needs to be rehashed.
    
    This is useful when security parameters are updated,
    allowing gradual migration of existing hashes.
    
    Args:
        password_hash: The stored Argon2 hash string
        
    Returns:
        True if the hash should be updated with new parameters
    """
    return ph.check_needs_rehash(password_hash)



