from getpass import getpass
from app import app, db, Admin

phone = input("Enter your Super Admin phone number: ").strip()
password = getpass("Create your password (minimum 14 characters): ")
confirm = getpass("Confirm your password: ")

if not phone:
    raise SystemExit("Phone number cannot be empty.")

if len(password) < 14:
    raise SystemExit("Password must contain at least 14 characters.")

if password != confirm:
    raise SystemExit("Passwords do not match.")

with app.app_context():
    if Admin.query.filter_by(phone=phone).first():
        raise SystemExit("This phone number already has an admin account.")

    admin = Admin(phone=phone, is_active=True)
    admin.set_password(password)

    db.session.add(admin)
    db.session.commit()

    print("Super Admin account created successfully.")
    print("Total admin accounts:", Admin.query.count())
