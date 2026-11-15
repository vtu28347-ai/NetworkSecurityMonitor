
from getpass import getpass
from modules.auth import init_auth_db, create_user

init_auth_db()

username = input("Enter admin username: ").strip()
password = getpass("Enter admin password: ")
confirm = getpass("Confirm admin password: ")

if not username or len(password) < 12:
    print("Username is required and password must be at least 12 characters.")
elif password != confirm:
    print("Passwords do not match.")
else:
    try:
        create_user(username, password, "admin")
        print("Admin account created successfully.")
    except Exception as error:
        print("Could not create account:", error)
