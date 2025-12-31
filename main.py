

import getpass
import sys

from database import initialize_database, create_user, get_password_hash, update_password_hash, user_exists
from security import hash_password, verify_password


def clear_screen():
    """Clear the terminal screen."""
    print("\n" * 2)


def print_header():
    """Print the application header."""
    print("=" * 50)
    print("       SECURE PASSWORD STORAGE SYSTEM")
    print("           Powered by Argon2 + SQLite")
    print("=" * 50)


def print_menu():
    """Display the main menu options."""
    print("\n--- Main Menu ---")
    print("1. Register new user")
    print("2. Login")
    print("3. Update password")
    print("4. Exit")
    print("-" * 20)


def get_username() -> str:
    """Prompt user for username input."""
    while True:
        username = input("Enter username: ").strip()
        if username:
            return username
        print("Username cannot be empty. Please try again.")


def get_password(prompt: str = "Enter password: ") -> str:
    """
    Prompt user for password input with masked entry.
    Uses getpass to hide password characters in terminal.
    """
    while True:
        try:
            password = getpass.getpass(prompt)
            if password:
                return password
            print("Password cannot be empty. Please try again.")
        except Exception as e:
            print(f"Error reading password: {e}")
            # Fallback for environments where getpass doesn't work
            password = input(prompt)
            if password:
                return password


def register_user() -> None:
    """
    Handle user registration.
    Hashes the password using Argon2 and stores it in the database.
    """
    print("\n--- User Registration ---")
    
    username = get_username()
    
    # Check if username already exists
    if user_exists(username):
        print(f"\n Error: Username '{username}' already exists.")
        return
    
    password = get_password("Enter password: ")
    confirm_password = get_password("Confirm password: ")
    
    # Verify passwords match
    if password != confirm_password:
        print("\n Error: Passwords do not match.")
        return
    
    # Validate password strength (basic check)
    if len(password) < 8:
        print("\n Error: Password must be at least 8 characters long.")
        return
    
    # Hash the password and store in database
    password_hash = hash_password(password)
    
    if create_user(username, password_hash):
        print(f"\n Success: User '{username}' registered successfully!")
    else:
        print(f"\n Error: Failed to register user '{username}'.")


def login_user() -> None:
    """
    Handle user login.
    Retrieves the stored hash and verifies the input password.
    """
    print("\n--- User Login ---")
    
    username = get_username()
    password = get_password("Enter password: ")

    # Retrieve stored password hash
    stored_hash = get_password_hash(username)
    
    if stored_hash is None:
        print(f"\n Error: Username or password incorrect")
        return
    
    
    
    # Verify the password against stored hash
    if verify_password(password, stored_hash):
        print(f"\n Success: Welcome back, {username}!")
        print("   Login successful. You are now authenticated.")
    else:
        print("\n Error: Username or password incorrect")


def update_user_password() -> None:
    """
    Handle password update.
    Re-authenticates user with old password before allowing password change.
    """
    print("\n--- Update Password ---")
    
    username = get_username()
    old_password = get_password("Enter current password: ")
    # Retrieve stored password hash
    stored_hash = get_password_hash(username)
    
    if stored_hash is None:
        print(f"\n Error: Current password or Username is incorrect.")
        return
    
    
    
    if not verify_password(old_password, stored_hash):
        print("\n Error: Current password or Username is incorrect. Password update denied.")
        return
    
    print("\n Identity verified. Please enter your new password.")
    
    # Get new password
    new_password = get_password("Enter new password: ")
    confirm_password = get_password("Confirm new password: ")
    
    # Verify new passwords match
    if new_password != confirm_password:
        print("\n Error: New passwords do not match.")
        return
    
    # Validate password strength
    if len(new_password) < 8:
        print("\n Error: Password must be at least 8 characters long.")
        return
    
    # Check if new password is same as old
    if new_password == old_password:
        print("\n  Warning: New password is the same as the old password.")
        confirm = input("Continue anyway? (y/n): ").strip().lower()
        if confirm != 'y':
            print("Password update cancelled.")
            return
    
    # Hash new password and update in database
    new_hash = hash_password(new_password)
    
    if update_password_hash(username, new_hash):
        print(f"\n Success: Password updated for user '{username}'!")
    else:
        print(f"\n Error: Failed to update password.")


def main():
    """Main application entry point."""
    # Initialize the database on startup
    initialize_database()
    
    print_header()
    
    while True:
        print_menu()
        
        try:
            choice = input("Select an option (1-4): ").strip()
            
            if choice == '1':
                register_user()
            elif choice == '2':
                login_user()
            elif choice == '3':
                update_user_password()
            elif choice == '4':
                print("\nThank you for using Secure Password Storage. Goodbye!")
                sys.exit(0)
            else:
                print("\n  Invalid option. Please select 1-4.")
                
        except KeyboardInterrupt:
            print("\n\nOperation cancelled by user.")
            continue
        except EOFError:
            print("\n\nExiting application.")
            sys.exit(0)


if __name__ == "__main__":
    main()
