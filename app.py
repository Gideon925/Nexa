import os
import math
import subprocess
import uuid
import calendar
import hashlib
import hmac
import secrets
import requests
import smtplib

from email.message import EmailMessage
from itsdangerous import URLSafeTimedSerializer, BadSignature, SignatureExpired

from dotenv import load_dotenv
from datetime import datetime, timedelta, date, timezone
from zoneinfo import ZoneInfo
from functools import wraps

from flask import (
    Flask, render_template, request, redirect,
    url_for, flash, session, abort, send_from_directory, jsonify
)

from flask_sqlalchemy import SQLAlchemy
from flask_wtf.csrf import CSRFProtect
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
from sqlalchemy import text, and_, or_, inspect as sqlalchemy_inspect
from sqlalchemy.exc import IntegrityError
from PIL import Image
import cloudinary
import cloudinary.uploader


# --------------------------------------------------
# ENVIRONMENT
# --------------------------------------------------

load_dotenv()

CLOUDINARY_ENABLED = all([
    os.environ.get("CLOUDINARY_CLOUD_NAME"),
    os.environ.get("CLOUDINARY_API_KEY"),
    os.environ.get("CLOUDINARY_API_SECRET")
])

if CLOUDINARY_ENABLED:
    cloudinary.config(
        cloud_name=os.environ["CLOUDINARY_CLOUD_NAME"],
        api_key=os.environ["CLOUDINARY_API_KEY"],
        api_secret=os.environ["CLOUDINARY_API_SECRET"],
        secure=True
    )

app = Flask(__name__)


NIGERIA_TIMEZONE = ZoneInfo("Africa/Lagos")


@app.template_filter("nigeria_time")
def nigeria_time(value):
    if value is None:
        return "Date unavailable"

    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)

    return value.astimezone(NIGERIA_TIMEZONE).strftime(
        "%d %b %Y · %I:%M %p"
    )

app.config["SECRET_KEY"] = os.environ.get(
    "SECRET_KEY", "development-key-change-before-deployment"
)

database_url = os.environ.get("DATABASE_URL", "").strip()

if database_url:
    if database_url.startswith("postgres://"):
        database_url = database_url.replace(
            "postgres://", "postgresql+psycopg://", 1
        )
    elif database_url.startswith("postgresql://"):
        database_url = database_url.replace(
            "postgresql://", "postgresql+psycopg://", 1
        )

    app.config["SQLALCHEMY_DATABASE_URI"] = database_url
else:
    app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite:///nexa.db"
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
app.config["MAX_CONTENT_LENGTH"] = 27 * 1024 * 1024

# Email configuration
MAIL_SERVER = os.environ.get("MAIL_SERVER", "smtp.gmail.com")
MAIL_PORT = int(os.environ.get("MAIL_PORT", "587"))
MAIL_USERNAME = os.environ.get("MAIL_USERNAME", "")
MAIL_PASSWORD = os.environ.get("MAIL_PASSWORD", "")
MAIL_DEFAULT_SENDER = os.environ.get("MAIL_DEFAULT_SENDER", MAIL_USERNAME)
ADMIN_EMAIL = os.environ.get("ADMIN_EMAIL", MAIL_USERNAME)

email_serializer = URLSafeTimedSerializer(app.config["SECRET_KEY"])


def generate_email_token(user):
    return email_serializer.dumps(
        {"user_id": user.id, "email": user.email},
        salt="nexa-email-verification"
    )


def verify_email_token(token, max_age=3600):
    return email_serializer.loads(
        token,
        salt="nexa-email-verification",
        max_age=max_age
    )


def send_nexa_email(recipient, subject, body):
    script_url = os.environ.get("NEXA_EMAIL_SCRIPT_URL", "").strip()
    secret = os.environ.get("NEXA_SECRET", "")

    if not script_url or not secret:
        app.logger.error("Google Apps Script email settings are incomplete.")
        return False

    try:
        response = requests.post(
            script_url,
            json={
                "secret": secret,
                "to": recipient,
                "subject": subject,
                "message": body
            },
            timeout=30
        )
        response.raise_for_status()
        result = response.json()

        if result.get("success") is True:
            app.logger.info("Email sent successfully through Google Apps Script.")
            return True

        app.logger.error(
            "Google Apps Script rejected email: %s",
            result.get("message", "Unknown error")
        )
        return False

    except Exception:
        app.logger.exception("Google Apps Script email delivery failed.")
        return False


UPLOAD_FOLDER = os.path.join(app.root_path, "static", "uploads")
os.makedirs(UPLOAD_FOLDER, exist_ok=True)


def store_profile_photo(upload, extension):
    if CLOUDINARY_ENABLED:
        upload.stream.seek(0)
        result = cloudinary.uploader.upload(
            upload.stream,
            folder="nexa/profile_photos",
            public_id=uuid.uuid4().hex,
            resource_type="image"
        )
        return "cloudinary:" + result["public_id"]

    filename = uuid.uuid4().hex + extension
    upload.stream.seek(0)
    upload.save(os.path.join(UPLOAD_FOLDER, filename))
    return filename


def delete_profile_photo(reference):
    if not reference:
        return

    if reference.startswith("cloudinary:"):
        if CLOUDINARY_ENABLED:
            cloudinary.uploader.destroy(
                reference.split(":", 1)[1],
                resource_type="image",
                invalidate=True
            )
    elif not reference.startswith(("http://", "https://")):
        local_path = os.path.join(
            UPLOAD_FOLDER, os.path.basename(reference)
        )
        if os.path.isfile(local_path):
            os.remove(local_path)


def profile_photo_url(reference):
    if not reference:
        return ""

    if reference.startswith("cloudinary:"):
        public_id = reference.split(":", 1)[1]
        return cloudinary.CloudinaryImage(public_id).build_url(secure=True)

    if reference.startswith(("http://", "https://")):
        return reference

    return url_for(
        "static",
        filename="uploads/" + os.path.basename(reference)
    )


app.jinja_env.globals["profile_photo_url"] = profile_photo_url

# Private storage for temporary Status pictures and videos.
STATUS_UPLOAD_FOLDER = os.path.join(app.instance_path, "status_uploads")
os.makedirs(STATUS_UPLOAD_FOLDER, exist_ok=True)

STATUS_MAX_FILE_SIZE = 25 * 1024 * 1024
STATUS_MAX_VIDEO_DURATION = 25
# Private storage for voice messages.
VOICE_UPLOAD_FOLDER = os.path.join(app.instance_path, "voice_uploads")
os.makedirs(VOICE_UPLOAD_FOLDER, exist_ok=True)

VOICE_MAX_FILE_SIZE = 8 * 1024 * 1024
VOICE_MAX_DURATION = 120
db = SQLAlchemy(app)
csrf = CSRFProtect()
csrf.init_app(app)


# --------------------------------------------------
# PAYSTACK CONFIGURATION
# --------------------------------------------------

PAYSTACK_SECRET_KEY = os.environ.get("PAYSTACK_SECRET_KEY", "")
PAYSTACK_MODE = os.environ.get("PAYSTACK_MODE", "test")
PAYSTACK_BASE_URL = "https://api.paystack.co"

CONTACT_UNLOCK_AMOUNT_KOBO = 80000

SUBSCRIPTION_PLANS = {
    "1_month": {
        "name": "1 Month",
        "amount": 380000,
        "months": 1
    },
    "5_months": {
        "name": "5 Months",
        "amount": 1900000,
        "months": 5
    },
    "12_months": {
        "name": "12 Months",
        "amount": 4560000,
        "months": 12
    }
}


# --------------------------------------------------
# USER MODEL
# --------------------------------------------------

class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)

    is_admin = db.Column(
        db.Boolean,
        nullable=False,
        default=False
    )
    is_approved = db.Column(
        db.Boolean,
        nullable=False,
        default=True
    )
    is_suspended = db.Column(
        db.Boolean,
        nullable=False,
        default=False
    )
    suspension_reason = db.Column(db.String(500), nullable=True)
    suspended_at = db.Column(db.DateTime, nullable=True)

    application_rejected = db.Column(
        db.Boolean, nullable=False, default=False
    )
    application_rejection_reason = db.Column(
        db.String(500), nullable=True
    )
    application_rejected_at = db.Column(db.DateTime, nullable=True)

    full_name = db.Column(db.String(100), nullable=False)
    email = db.Column(db.String(150), unique=True, nullable=False)

    email_verified = db.Column(
        db.Boolean,
        nullable=False,
        default=False
    )

    email_verified_at = db.Column(db.DateTime, nullable=True)

    email_verification_code_hash = db.Column(db.String(64), nullable=True)
    email_verification_expires_at = db.Column(db.DateTime, nullable=True)
    email_verification_attempts = db.Column(
        db.Integer, nullable=False, default=0
    )
    password_reset_token_hash = db.Column(db.String(64), nullable=True)
    must_change_password = db.Column(db.Boolean, nullable=False, default=False)
    temporary_password_expires_at = db.Column(db.DateTime, nullable=True)
    phone = db.Column(db.String(30), nullable=False)
    date_of_birth = db.Column(db.Date, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)

    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    trial_ends_at = db.Column(
        db.DateTime,
        nullable=True,
        default=None
    )

    contact_sharing_enabled = db.Column(db.Boolean, default=False)

    gender = db.Column(db.String(30), default="")
    location = db.Column(db.String(150), default="")
    bio = db.Column(db.Text, default="")
    interests = db.Column(db.String(500), default="")
    connection_preference = db.Column(db.String(50), default="")
    profile_photo = db.Column(db.String(255), default="")

    def set_password(self, password):
        self.password_hash = generate_password_hash(password)

    def check_password(self, password):
        return check_password_hash(self.password_hash, password)
# --------------------------------------------------
# NEXA SUPER ADMIN MODEL
# --------------------------------------------------

class Admin(db.Model):
    id = db.Column(db.Integer, primary_key=True)

    phone = db.Column(
        db.String(30),
        unique=True,
        nullable=False
    )

    password_hash = db.Column(
        db.String(255),
        nullable=False
    )

    is_active = db.Column(
        db.Boolean,
        nullable=False,
        default=True
    )

    created_at = db.Column(
        db.DateTime,
        default=datetime.utcnow,
        nullable=False
    )

    def set_password(self, password):
        self.password_hash = generate_password_hash(password)

    def check_password(self, password):
        return check_password_hash(self.password_hash, password)



class LoginAttempt(db.Model):
    key_hash = db.Column(db.String(64), primary_key=True)
    failed_attempts = db.Column(db.Integer, nullable=False, default=0)
    window_started_at = db.Column(db.DateTime, nullable=False)
    locked_until = db.Column(db.DateTime, nullable=True)


LOGIN_MAX_FAILURES = 5
LOGIN_WINDOW = timedelta(minutes=15)
LOGIN_LOCKOUT = timedelta(minutes=15)


def _login_attempt_key(scope, identifier):
    value = f"{scope}:{str(identifier or '').strip().lower()}"
    return hmac.new(
        app.config["SECRET_KEY"].encode("utf-8"),
        value.encode("utf-8"),
        hashlib.sha256
    ).hexdigest()


def login_is_throttled(scope, identifier):
    key = _login_attempt_key(scope, identifier)
    record = db.session.get(LoginAttempt, key)

    if record is None:
        return False

    now = datetime.utcnow()

    if record.locked_until and now < record.locked_until:
        return True

    if (
        record.locked_until
        or now - record.window_started_at >= LOGIN_WINDOW
    ):
        record.failed_attempts = 0
        record.window_started_at = now
        record.locked_until = None
        db.session.commit()

    return False


def record_login_failure(scope, identifier):
    key = _login_attempt_key(scope, identifier)
    now = datetime.utcnow()
    record = db.session.get(LoginAttempt, key)

    if record is None:
        record = LoginAttempt(
            key_hash=key,
            failed_attempts=0,
            window_started_at=now
        )
        db.session.add(record)

    if now - record.window_started_at >= LOGIN_WINDOW:
        record.failed_attempts = 0
        record.window_started_at = now
        record.locked_until = None

    record.failed_attempts += 1

    if record.failed_attempts >= LOGIN_MAX_FAILURES:
        record.locked_until = now + LOGIN_LOCKOUT

    try:
        db.session.commit()
    except IntegrityError:
        db.session.rollback()

        # Another request may have created this account's record first.
        record = db.session.get(LoginAttempt, key)
        if record is None:
            return

        now = datetime.utcnow()

        if now - record.window_started_at >= LOGIN_WINDOW:
            record.failed_attempts = 0
            record.window_started_at = now
            record.locked_until = None

        record.failed_attempts += 1

        if record.failed_attempts >= LOGIN_MAX_FAILURES:
            record.locked_until = now + LOGIN_LOCKOUT

        db.session.commit()


def clear_login_failures(scope, identifier):
    key = _login_attempt_key(scope, identifier)
    record = db.session.get(LoginAttempt, key)

    if record is not None:
        db.session.delete(record)
        db.session.commit()


# --------------------------------------------------
# PAYMENT MODEL
# --------------------------------------------------

class Payment(db.Model):
    id = db.Column(db.Integer, primary_key=True)

    user_id = db.Column(
        db.Integer,
        db.ForeignKey("user.id"),
        nullable=False
    )

    target_user_id = db.Column(
        db.Integer,
        db.ForeignKey("user.id"),
        nullable=True
    )

    reference = db.Column(
        db.String(100),
        unique=True,
        nullable=False
    )

    purpose = db.Column(db.String(40), nullable=False)
    amount_kobo = db.Column(db.Integer, nullable=False)

    currency = db.Column(db.String(3), default="NGN", nullable=False)
    status = db.Column(db.String(20), default="pending", nullable=False)

    provider_transaction_id = db.Column(db.String(100), nullable=True)

    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    paid_at = db.Column(db.DateTime, nullable=True)


# --------------------------------------------------
# CONTACT UNLOCK MODEL
# --------------------------------------------------

class ContactUnlock(db.Model):
    id = db.Column(db.Integer, primary_key=True)

    buyer_id = db.Column(
        db.Integer,
        db.ForeignKey("user.id"),
        nullable=False
    )

    profile_owner_id = db.Column(
        db.Integer,
        db.ForeignKey("user.id"),
        nullable=False
    )

    payment_id = db.Column(
        db.Integer,
        db.ForeignKey("payment.id"),
        unique=True,
        nullable=False
    )

    created_at = db.Column(
        db.DateTime,
        default=datetime.utcnow,
        nullable=False
    )

    expires_at = db.Column(db.DateTime, nullable=True)

    __table_args__ = (
        db.UniqueConstraint(
            "buyer_id",
            "profile_owner_id",
            name="unique_contact_unlock"
        ),
    )


# --------------------------------------------------
# SUBSCRIPTION MODEL
# --------------------------------------------------

class Subscription(db.Model):
    id = db.Column(db.Integer, primary_key=True)

    user_id = db.Column(
        db.Integer,
        db.ForeignKey("user.id"),
        unique=True,
        nullable=False
    )

    status = db.Column(
        db.String(20),
        default="inactive",
        nullable=False
    )

    current_period_start = db.Column(db.DateTime, nullable=True)
    current_period_end = db.Column(db.DateTime, nullable=True)

    updated_at = db.Column(
        db.DateTime,
        default=datetime.utcnow,
        onupdate=datetime.utcnow
    )


# --------------------------------------------------
# CONNECTION REQUEST MODEL
# --------------------------------------------------

class ConnectionRequest(db.Model):
    id = db.Column(db.Integer, primary_key=True)

    sender_id = db.Column(
        db.Integer,
        db.ForeignKey("user.id"),
        nullable=False
    )

    receiver_id = db.Column(
        db.Integer,
        db.ForeignKey("user.id"),
        nullable=False
    )

    status = db.Column(
        db.String(20),
        default="pending",
        nullable=False
    )

    created_at = db.Column(
        db.DateTime,
        default=datetime.utcnow,
        nullable=False
    )

    responded_at = db.Column(db.DateTime, nullable=True)

    __table_args__ = (
        db.UniqueConstraint(
            "sender_id",
            "receiver_id",
            name="unique_connection_request"
        ),
    )


# --------------------------------------------------
# PRIVATE MESSAGE MODEL
# --------------------------------------------------

class Message(db.Model):
    id = db.Column(db.Integer, primary_key=True)

    sender_id = db.Column(
        db.Integer,
        db.ForeignKey("user.id"),
        nullable=False
    )

    receiver_id = db.Column(
        db.Integer,
        db.ForeignKey("user.id"),
        nullable=False
    )

    body = db.Column(db.Text, nullable=False)

    created_at = db.Column(
        db.DateTime,
        default=datetime.utcnow,
        nullable=False
    )

    read_at = db.Column(db.DateTime, nullable=True)


# --------------------------------------------------
# PRIVATE MESSAGE ATTACHMENT MODEL
# --------------------------------------------------

class MessageAttachment(db.Model):
    id = db.Column(db.Integer, primary_key=True)

    message_id = db.Column(
        db.Integer,
        db.ForeignKey("message.id"),
        nullable=False
    )

    filename = db.Column(
        db.String(255),
        nullable=False
    )

    media_type = db.Column(
        db.String(30),
        nullable=False,
        default="audio"
    )

    duration_seconds = db.Column(
        db.Integer,
        nullable=True
    )

    created_at = db.Column(
        db.DateTime,
        default=datetime.utcnow,
        nullable=False
    )


# --------------------------------------------------
# MEMBER BLOCK MODEL
# --------------------------------------------------

class MemberBlock(db.Model):
    id = db.Column(db.Integer, primary_key=True)

    blocker_id = db.Column(
        db.Integer,
        db.ForeignKey("user.id"),
        nullable=False
    )

    blocked_id = db.Column(
        db.Integer,
        db.ForeignKey("user.id"),
        nullable=False
    )

    created_at = db.Column(
        db.DateTime,
        default=datetime.utcnow,
        nullable=False
    )

    __table_args__ = (
        db.UniqueConstraint(
            "blocker_id",
            "blocked_id",
            name="unique_member_block"
        ),
    )


# --------------------------------------------------
# STATUS MODEL
# --------------------------------------------------

class Status(db.Model):
    id = db.Column(db.Integer, primary_key=True)

    user_id = db.Column(
        db.Integer,
        db.ForeignKey("user.id"),
        nullable=False
    )

    filename = db.Column(
        db.String(255),
        nullable=False
    )

    media_type = db.Column(
        db.String(10),
        nullable=False,
        default="image"
    )

    text_content = db.Column(db.Text, nullable=True)
    caption = db.Column(db.Text, nullable=True)

    background_color = db.Column(
        db.String(20),
        nullable=False,
        default="#5631A8"
    )

    duration_seconds = db.Column(
        db.Float,
        nullable=False
    )

    uploaded_at = db.Column(
        db.DateTime,
        default=datetime.utcnow,
        nullable=False
    )

    expires_at = db.Column(
        db.DateTime,
        nullable=False,
        index=True
    )

    __table_args__ = (
        db.Index("ix_status_user_id", "user_id"),
    )


class StatusView(db.Model):
    id = db.Column(db.Integer, primary_key=True)

    status_id = db.Column(
        db.Integer,
        db.ForeignKey("status.id", ondelete="CASCADE"),
        nullable=False
    )

    viewer_id = db.Column(
        db.Integer,
        db.ForeignKey("user.id"),
        nullable=False
    )

    viewed_at = db.Column(
        db.DateTime,
        default=datetime.utcnow,
        nullable=False
    )

    __table_args__ = (
        db.UniqueConstraint(
            "status_id",
            "viewer_id",
            name="unique_status_viewer"
        ),
        db.Index("ix_status_view_viewer", "viewer_id"),
    )



class StatusLike(db.Model):
    id = db.Column(db.Integer, primary_key=True)

    status_id = db.Column(
        db.Integer,
        db.ForeignKey("status.id", ondelete="CASCADE"),
        nullable=False
    )

    user_id = db.Column(
        db.Integer,
        db.ForeignKey("user.id"),
        nullable=False
    )

    created_at = db.Column(
        db.DateTime,
        default=datetime.utcnow,
        nullable=False
    )

    __table_args__ = (
        db.UniqueConstraint(
            "status_id",
            "user_id",
            name="unique_status_like"
        ),
        db.Index("ix_status_like_status", "status_id"),
    )


class StatusComment(db.Model):
    id = db.Column(db.Integer, primary_key=True)

    status_id = db.Column(
        db.Integer,
        db.ForeignKey("status.id", ondelete="CASCADE"),
        nullable=False
    )

    user_id = db.Column(
        db.Integer,
        db.ForeignKey("user.id"),
        nullable=False
    )

    comment = db.Column(db.Text, nullable=False)

    created_at = db.Column(
        db.DateTime,
        default=datetime.utcnow,
        nullable=False
    )

    __table_args__ = (
        db.Index("ix_status_comment_status", "status_id"),
    )


# --------------------------------------------------

# MEMBER REPORT MODEL
# --------------------------------------------------

class MemberReport(db.Model):
    id = db.Column(db.Integer, primary_key=True)

    reporter_id = db.Column(
        db.Integer,
        db.ForeignKey("user.id"),
        nullable=False
    )

    reported_user_id = db.Column(
        db.Integer,
        db.ForeignKey("user.id"),
        nullable=False
    )

    reason = db.Column(db.String(100), nullable=False)
    details = db.Column(db.Text, nullable=True)

    status = db.Column(
        db.String(20),
        default="pending",
        nullable=False
    )

    created_at = db.Column(
        db.DateTime,
        default=datetime.utcnow,
        nullable=False
    )


# --------------------------------------------------
# NOTIFICATION MODEL
# --------------------------------------------------

class Notification(db.Model):
    id = db.Column(db.Integer, primary_key=True)

    user_id = db.Column(
        db.Integer,
        db.ForeignKey("user.id"),
        nullable=False
    )

    actor_id = db.Column(
        db.Integer,
        db.ForeignKey("user.id"),
        nullable=True
    )

    notification_type = db.Column(
        db.String(50),
        nullable=False
    )

    message = db.Column(db.String(255), nullable=False)

    target_url = db.Column(db.String(255), nullable=True)

    is_read = db.Column(
        db.Boolean,
        default=False,
        nullable=False
    )

    created_at = db.Column(
        db.DateTime,
        default=datetime.utcnow,
        nullable=False
    )


# --------------------------------------------------
# GENERAL HELPERS
# --------------------------------------------------

def login_required(function):
    @wraps(function)
    def wrapper(*args, **kwargs):
        if "user_id" not in session:
            flash("Please sign in first.", "error")
            return redirect(url_for("login"))

        user = get_current_user()

        if user is None:
            session.clear()
            flash("Please sign in again.", "error")
            return redirect(url_for("login"))

        if not user.email_verified and function.__name__ != "logout":
            return redirect(url_for("verification_pending"))

        if user.application_rejected and function.__name__ != "logout":
            session.clear()
            flash(
                "Your Nexa application was not approved. Please contact Nexa support.",
                "error"
            )
            return redirect(url_for("login"))

        if user.is_suspended and function.__name__ != "logout":
            session.clear()
            flash("Your Nexa account has been suspended. Contact support.", "error")
            return redirect(url_for("login"))

        if not user.is_approved and function.__name__ != "logout":
            return redirect(url_for("approval_pending"))

        if (
            user.must_change_password
            and function.__name__ not in ("change_temporary_password", "logout")
        ):
            flash("Please create your new password before continuing.", "warning")
            return redirect(url_for("change_temporary_password"))

        return function(*args, **kwargs)

    return wrapper


def get_current_user():
    return db.session.get(User, session.get("user_id"))


def is_profile_complete(user):
    if user is None:
        return False

    required_values = [
        user.full_name, user.email, user.phone, user.date_of_birth,
        user.gender, user.location, user.bio, user.interests,
        user.connection_preference, user.profile_photo
    ]

    if not all(required_values):
        return False

    email = user.email.strip()
    if email.count("@") != 1 or "." not in email.rsplit("@", 1)[1]:
        return False

    phone_digits = "".join(c for c in user.phone if c.isdigit())
    if not 7 <= len(phone_digits) <= 15:
        return False

    if user.gender not in ["Male", "Female", "Other"]:
        return False

    allowed_preferences = [
        "Dating", "Friendship", "Friends with benefits",
        "Casual connections", "Serious relationship"
    ]
    if user.connection_preference not in allowed_preferences:
        return False

    if len(user.full_name.strip()) < 2:
        return False

    if len(user.bio.strip()) < 10 or len(user.interests.strip()) < 3:
        return False

    today = date.today()
    age = today.year - user.date_of_birth.year - (
        (today.month, today.day) <
        (user.date_of_birth.month, user.date_of_birth.day)
    )

    if user.date_of_birth > today or age < 18:
        return False

    if user.profile_photo.startswith(
        ("cloudinary:", "http://", "https://")
    ):
        return True

    photo_path = os.path.join(
        UPLOAD_FOLDER, os.path.basename(user.profile_photo)
    )

    if not os.path.isfile(photo_path):
        return False

    try:
        with Image.open(photo_path) as image:
            if image.format not in ["JPEG", "PNG", "WEBP"]:
                return False
            if image.width < 400 or image.height < 400:
                return False
            image.verify()
    except Exception:
        return False

    return True


def profile_complete_required(function):
    @wraps(function)
    def wrapper(*args, **kwargs):
        user = get_current_user()

        if user is None:
            session.clear()
            return redirect(url_for("login"))

        if not is_profile_complete(user):
            flash(
                "Please complete all required profile information and upload "
                "a clear photo before using member features.",
                "warning"
            )
            return redirect(url_for("profile"))

        return function(*args, **kwargs)

    return wrapper


def members_blocked_either_way(first_user_id, second_user_id):
    """Return True if either member has blocked the other."""
    if first_user_id == second_user_id:
        return False

    return MemberBlock.query.filter(
        or_(
            and_(
                MemberBlock.blocker_id == first_user_id,
                MemberBlock.blocked_id == second_user_id
            ),
            and_(
                MemberBlock.blocker_id == second_user_id,
                MemberBlock.blocked_id == first_user_id
            )
        )
    ).first() is not None


def get_video_duration(file_path):
    """Measure video duration using FFprobe, not browser-supplied metadata."""
    try:
        result = subprocess.run(
            [
                "ffprobe",
                "-v", "error",
                "-show_entries", "format=duration",
                "-of", "default=noprint_wrappers=1:nokey=1",
                file_path
            ],
            capture_output=True,
            text=True,
            check=True,
            timeout=15
        )

        duration = float(result.stdout.strip())

        if not math.isfinite(duration) or duration <= 0:
            return None

        return duration

    except (
        subprocess.SubprocessError,
        FileNotFoundError,
        ValueError,
        OSError
    ):
        return None


def get_audio_duration(file_path):
    """Measure voice recording duration using FFprobe."""
    try:
        result = subprocess.run(
            [
                "ffprobe",
                "-v", "error",
                "-show_entries", "format=duration",
                "-of", "default=noprint_wrappers=1:nokey=1",
                file_path
            ],
            capture_output=True,
            text=True,
            check=True,
            timeout=15
        )

        duration = float(result.stdout.strip())

        if not math.isfinite(duration) or duration <= 0:
            return None

        return duration

    except (
        subprocess.SubprocessError,
        FileNotFoundError,
        ValueError,
        OSError
    ):
        return None


def get_membership_status(user):
    """Keep Nexa free while preserving recognition of active paid subscriptions."""
    now = datetime.utcnow()

    subscription = Subscription.query.filter_by(user_id=user.id).first()

    if (
        subscription
        and subscription.status == "active"
        and subscription.current_period_end
        and subscription.current_period_end > now
    ):
        days_remaining = max(
            1,
            math.ceil(
                (subscription.current_period_end - now).total_seconds() / 86400
            )
        )
        return {
            "active": True,
            "type": "paid",
            "days_remaining": days_remaining,
        }

    return {
        "active": True,
        "type": "free",
        "days_remaining": 0,
    }


def subscription_required(function):
    @wraps(function)
    def wrapper(*args, **kwargs):
        user = get_current_user()

        if user is None:
            session.clear()
            return redirect(url_for("login"))

        if not get_membership_status(user)["active"]:
            flash(
                "Your free trial or subscription has expired. "
                "Please choose a membership plan to continue.",
                "warning"
            )
            return redirect(url_for("subscription"))

        return function(*args, **kwargs)

    return wrapper


def add_months(original_date, months):
    """Add calendar months without losing valid end-of-month dates."""

    month_index = original_date.month - 1 + months
    year = original_date.year + month_index // 12
    month = month_index % 12 + 1

    day = min(
        original_date.day,
        calendar.monthrange(year, month)[1]
    )

    return original_date.replace(
        year=year,
        month=month,
        day=day
    )


# --------------------------------------------------
# PAYSTACK PAYMENT VERIFICATION
# --------------------------------------------------

def verify_and_complete_payment(reference):
    """
    Verify a transaction directly with Paystack.
    Activate a subscription only after the exact payment
    amount, currency, reference and status are confirmed.
    """

    if not PAYSTACK_SECRET_KEY:
        raise ValueError("Paystack secret key is not configured.")

    payment = Payment.query.filter_by(reference=reference).first()

    if payment is None:
        raise ValueError("Payment reference was not found.")

    # Prevent duplicate subscription activation.
    if payment.status == "success":
        return payment

    response = requests.get(
        f"{PAYSTACK_BASE_URL}/transaction/verify/{reference}",
        headers={
            "Authorization": f"Bearer {PAYSTACK_SECRET_KEY}",
            "Content-Type": "application/json"
        },
        timeout=30
    )

    response.raise_for_status()
    result = response.json()

    if not result.get("status"):
        raise ValueError("Paystack could not verify this payment.")

    transaction = result.get("data", {})

    if transaction.get("status") != "success":
        raise ValueError("The payment has not been completed.")

    if transaction.get("reference") != payment.reference:
        raise ValueError("Payment reference does not match.")

    if transaction.get("amount") != payment.amount_kobo:
        raise ValueError("Payment amount does not match.")

    if transaction.get("currency") != "NGN":
        raise ValueError("Payment currency is not supported.")

    if payment.purpose == "contact_unlock":
        owner = db.session.get(User, payment.target_user_id)

        if owner is None or owner.id == payment.user_id:
            raise ValueError("Invalid contact unlock account.")

        now = datetime.utcnow()

        if members_blocked_either_way(payment.user_id, owner.id):
            payment.status = "success"
            payment.provider_transaction_id = str(transaction.get("id", ""))
            payment.paid_at = now
            db.session.commit()
            return payment

        if not owner.contact_sharing_enabled or not owner.phone:
            raise ValueError("This member is not sharing their phone number.")

        existing_unlock = ContactUnlock.query.filter_by(
            buyer_id=payment.user_id,
            profile_owner_id=owner.id
        ).first()

        now = datetime.utcnow()
        expires = now + timedelta(minutes=5)

        if existing_unlock is None:
            existing_unlock = ContactUnlock(
                buyer_id=payment.user_id,
                profile_owner_id=owner.id,
                payment_id=payment.id,
                created_at=now,
                expires_at=expires
            )
            db.session.add(existing_unlock)
        else:
            existing_unlock.payment_id = payment.id
            existing_unlock.created_at = now
            existing_unlock.expires_at = expires

        payment.status = "success"
        payment.provider_transaction_id = str(transaction.get("id", ""))
        payment.paid_at = now

        db.session.commit()
        return payment

    if payment.purpose not in (
        "subscription_1_month",
        "subscription_5_months",
        "subscription_6_months",
        "subscription_12_months"
    ):
        raise ValueError("This payment purpose is not supported yet.")

    user = db.session.get(User, payment.user_id)

    if user is None:
        raise ValueError("The account for this payment was not found.")

    months_by_purpose = {
        "subscription_1_month": 1,
        "subscription_5_months": 5,
        "subscription_6_months": 6,
        "subscription_12_months": 12
    }

    months = months_by_purpose[payment.purpose]

    now = datetime.utcnow()

    subscription = Subscription.query.filter_by(
        user_id=user.id
    ).first()

    if subscription is None:
        subscription = Subscription(
            user_id=user.id,
            status="active",
            current_period_start=now,
            current_period_end=add_months(now, months)
        )

        db.session.add(subscription)

    else:
        old_end = subscription.current_period_end

        if (
            subscription.status == "active"
            and old_end
            and old_end > now
        ):
            start_date = old_end
        else:
            start_date = now

        subscription.status = "active"

        if subscription.current_period_start is None:
            subscription.current_period_start = now

        subscription.current_period_end = add_months(
            start_date,
            months
        )

    payment.status = "success"
    payment.provider_transaction_id = str(transaction.get("id", ""))
    payment.paid_at = now

    db.session.commit()

    return payment


# --------------------------------------------------
# HOME
# --------------------------------------------------

@app.route("/")
def home():
    return render_template("index.html")


# --------------------------------------------------
# REGISTRATION
# --------------------------------------------------


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        full_name = request.form.get("full_name", "").strip()
        email = request.form.get("email", "").strip().lower()
        phone = request.form.get("phone", "").strip()
        dob_text = request.form.get("date_of_birth", "").strip()
        gender = request.form.get("gender", "").strip()
        location = request.form.get("location", "").strip()
        bio = request.form.get("bio", "").strip()
        interests = request.form.get("interests", "").strip()
        connection_preference = request.form.get(
            "connection_preference", ""
        ).strip()
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")
        photo_file = request.files.get("profile_photo")

        if not all([
            full_name, email, phone, dob_text, gender, location,
            bio, interests, connection_preference, password,
            confirm_password
        ]):
            flash("Please complete all required fields.", "error")
            return redirect(url_for("register"))

        if not photo_file or not photo_file.filename:
            flash("Please upload a profile photo.", "error")
            return redirect(url_for("register"))

        if gender not in ["Male", "Female", "Other"]:
            flash("Please select a valid gender.", "error")
            return redirect(url_for("register"))

        allowed_preferences = [
            "Dating",
            "Friendship",
            "Friends with benefits",
            "Casual connections",
            "Serious relationship"
        ]

        if connection_preference not in allowed_preferences:
            flash("Please select a valid connection preference.", "error")
            return redirect(url_for("register"))

        if len(location) < 2:
            flash("Please enter a valid location.", "error")
            return redirect(url_for("register"))

        if len(bio) < 10 or len(bio) > 1000:
            flash("Your bio must contain between 10 and 1000 characters.", "error")
            return redirect(url_for("register"))

        if len(interests) < 3 or len(interests) > 500:
            flash("Your interests must contain between 3 and 500 characters.", "error")
            return redirect(url_for("register"))

        if request.form.get("age_confirmed") != "yes":
            flash("You must confirm that you are at least 18.", "error")
            return redirect(url_for("register"))

        if request.form.get("terms") != "yes":
            flash("You must accept the Terms and Privacy Policy.", "error")
            return redirect(url_for("register"))

        try:
            dob = datetime.strptime(dob_text, "%Y-%m-%d").date()
        except ValueError:
            flash("Please enter a valid date of birth.", "error")
            return redirect(url_for("register"))

        today = date.today()
        age = today.year - dob.year - (
            (today.month, today.day) < (dob.month, dob.day)
        )

        if dob > today or age < 18:
            flash("Nexa is only available to people aged 18 and above.", "error")
            return redirect(url_for("register"))

        if len(password) < 8:
            flash("Password must contain at least 8 characters.", "error")
            return redirect(url_for("register"))

        if password != confirm_password:
            flash("Your passwords do not match.", "error")
            return redirect(url_for("register"))

        if User.query.filter_by(email=email).first():
            flash("An account with this email already exists.", "error")
            return redirect(url_for("register"))

        # Validate the actual uploaded image, not just its filename.
        try:
            photo_file.stream.seek(0)
            photo_data = photo_file.stream.read(5 * 1024 * 1024 + 1)

            if len(photo_data) > 5 * 1024 * 1024:
                flash("Your profile photo must not exceed 5 MB.", "error")
                return redirect(url_for("register"))

            photo_file.stream.seek(0)
            image = Image.open(photo_file.stream)

            image_format = image.format
            width, height = image.size

            if image_format not in ["JPEG", "PNG", "WEBP"]:
                flash("Upload a JPEG, PNG or WEBP image.", "error")
                return redirect(url_for("register"))

            if width < 400 or height < 400:
                flash("Your profile photo must be at least 400 x 400 pixels.", "error")
                return redirect(url_for("register"))

            image.verify()
            photo_file.stream.seek(0)

        except Exception:
            flash("The uploaded profile photo is invalid or damaged.", "error")
            return redirect(url_for("register"))

        extensions = {
            "JPEG": ".jpg",
            "PNG": ".png",
            "WEBP": ".webp"
        }

        photo_reference = None

        try:
            photo_reference = store_profile_photo(
                photo_file, extensions[image_format]
            )

            user = User(
                full_name=full_name,
                email=email,
                phone=phone,
                date_of_birth=dob,
                gender=gender,
                location=location,
                bio=bio,
                interests=interests,
                connection_preference=connection_preference,
                profile_photo=photo_reference,
                contact_sharing_enabled=False,
                email_verified=False,
                is_approved=False,
                is_suspended=False
            )

            user.set_password(password)

            db.session.add(user)
            db.session.commit()

        except Exception:
            db.session.rollback()

            try:
                delete_profile_photo(photo_reference)
            except Exception:
                app.logger.exception("Could not clean up an unsuccessful profile photo upload.")

            app.logger.exception("Could not create the new Nexa account.")
            flash("We could not create your account. Please try again.", "error")
            return redirect(url_for("register"))

        session.clear()
        session["pending_verification_email"] = user.email

        try:
            email_sent = send_verification_email(user)
        except Exception:
            app.logger.exception("Could not send verification email.")
            email_sent = False

        if email_sent:
            flash(
                "Account created. Check your email for your six-digit verification code.",
                "success"
            )
        else:
            flash(
                "Your account was created, but the email could not be sent. "
                "Please use Resend Verification.",
                "warning"
            )

        return redirect(url_for("verification_pending"))

    return render_template("auth/register.html")


def hash_email_otp(user_id, otp):
    secret = app.config["SECRET_KEY"].encode("utf-8")
    message = f"{user_id}:{otp}".encode("utf-8")

    return hmac.new(
        secret,
        message,
        hashlib.sha256
    ).hexdigest()


def send_verification_email(user):
    otp = f"{secrets.randbelow(1000000):06d}"

    user.email_verification_code_hash = hash_email_otp(user.id, otp)
    user.email_verification_expires_at = (
        datetime.utcnow() + timedelta(minutes=10)
    )
    user.email_verification_attempts = 0

    db.session.commit()

    body = (
        f"Hello {user.full_name},\n\n"
        "Welcome to Nexa. Your email verification code is:\n\n"
        f"{otp}\n\n"
        "This code expires in 10 minutes.\n"
        "You have a maximum of 5 attempts.\n\n"
        "If you did not create this account, you can ignore this email.\n\n"
        "Nexa Team"
    )

    return send_nexa_email(
        user.email,
        "Your Nexa verification code",
        body
    )


def send_admin_new_member_notification(user):
    if not ADMIN_EMAIL:
        app.logger.error("Admin email is not configured.")
        return False

    details = [
        "A new member has successfully verified their email and joined Nexa.",
        "",
        f"Full name: {user.full_name}",
        f"Email address: {user.email}",
        f"Phone number: {user.phone}",
        f"Date of birth: {user.date_of_birth}",
        f"Gender: {user.gender or 'Not provided'}",
        f"Location: {user.location or 'Not provided'}",
        f"Bio: {user.bio or 'Not provided'}",
        f"Interests: {user.interests or 'Not provided'}",
        f"Connection preference: {user.connection_preference or 'Not provided'}",
        f"Profile photo: {user.profile_photo or 'Not provided'}",
        f"Registration date: {user.created_at}",
        "",
        "This member has successfully completed email verification.",
        "Nexa Administration"
    ]

    return send_nexa_email(
        ADMIN_EMAIL,
        "New verified member joined Nexa",
        "\n".join(details)
    )


@app.route("/verification-pending")
def verification_pending():
    email = session.get("pending_verification_email")

    return render_template(
        "auth/verification_pending.html",
        email=email
    )


@app.route("/verify-email-otp", methods=["POST"])
def verify_email_otp():
    email = session.get("pending_verification_email", "").strip().lower()
    otp = request.form.get("otp", "").strip()

    if not email:
        flash("Please register or sign in again.", "error")
        return redirect(url_for("login"))

    user = User.query.filter_by(email=email).first()

    if user is None:
        flash("Account not found. Please register again.", "error")
        return redirect(url_for("register"))

    if user.email_verified:
        flash("Your email is already verified. Please sign in.", "success")
        return redirect(url_for("login"))

    if not otp.isdigit() or len(otp) != 6:
        flash("Enter the six-digit verification code.", "error")
        return redirect(url_for("verification_pending"))

    if user.email_verification_attempts >= 5:
        user.email_verification_code_hash = None
        user.email_verification_expires_at = None
        db.session.commit()
        flash("Too many incorrect attempts. Request a new code.", "error")
        return redirect(url_for("verification_pending"))

    if (
        user.email_verification_expires_at is None
        or datetime.utcnow() > user.email_verification_expires_at
    ):
        user.email_verification_code_hash = None
        user.email_verification_expires_at = None
        db.session.commit()
        flash("Your code has expired. Request a new one.", "error")
        return redirect(url_for("verification_pending"))

    submitted_hash = hash_email_otp(user.id, otp)

    if (
        not user.email_verification_code_hash
        or not hmac.compare_digest(
            submitted_hash,
            user.email_verification_code_hash
        )
    ):
        user.email_verification_attempts += 1

        if user.email_verification_attempts >= 5:
            user.email_verification_code_hash = None
            user.email_verification_expires_at = None
            flash("Too many incorrect attempts. Request a new code.", "error")
        else:
            remaining = 5 - user.email_verification_attempts
            flash(
                f"Incorrect code. You have {remaining} attempts remaining.",
                "error"
            )

        db.session.commit()
        return redirect(url_for("verification_pending"))

    user.email_verified = True
    user.email_verified_at = datetime.utcnow()

    # Start the 30-day free trial after successful email verification.
    user.trial_ends_at = datetime.utcnow() + timedelta(days=30)

    user.email_verification_code_hash = None
    user.email_verification_expires_at = None
    user.email_verification_attempts = 0

    db.session.commit()

    session.clear()

    try:
        send_admin_new_member_notification(user)
    except Exception:
        app.logger.exception("Could not send new-member admin notification.")

    flash(
        "Your email is verified successfully. Your application is now "
        "awaiting Super Admin review. You will be notified when a decision "
        "is made.",
        "success"
    )
    return redirect(url_for("approval_pending"))


@app.route("/resend-verification", methods=["POST"])
def resend_verification():
    email = session.get("pending_verification_email", "").strip().lower()

    if not email:
        email = request.form.get("email", "").strip().lower()

    user = User.query.filter_by(email=email).first() if email else None

    if user and not user.email_verified:
        session["pending_verification_email"] = user.email

        try:
            if send_verification_email(user):
                flash("A new six-digit verification code has been sent.", "success")
            else:
                flash("Email delivery is not configured yet. Please try again later.", "warning")
        except Exception:
            app.logger.exception("Could not resend verification code.")
            flash("We could not send the email. Please try again later.", "error")
    else:
        flash("If the account needs verification, a new code can be requested.", "info")

    return redirect(url_for("verification_pending"))


@app.route("/approval-pending")
def approval_pending():
    return render_template("approval_pending.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        if login_is_throttled("member", email):
            flash(
                "Too many unsuccessful sign-in attempts. Please try again in 15 minutes.",
                "error"
            )
            return render_template("auth/login.html")

        user = User.query.filter_by(email=email).first()

        if user and user.check_password(password):
            clear_login_failures("member", email)

            if not user.email_verified:
                session.clear()
                session["pending_verification_email"] = user.email
                flash("Please verify your email before signing in.", "warning")
                return redirect(url_for("verification_pending"))

            if user.application_rejected:
                flash(
                    "Your Nexa application was not approved. Please contact Nexa support.",
                    "error"
                )
                return redirect(url_for("login"))

            if user.is_suspended:
                flash("Your Nexa account has been suspended. Contact support.", "error")
                return redirect(url_for("login"))

            if not user.is_approved:
                flash("Your email is verified, but your account is awaiting Super Admin approval.", "warning")
                return redirect(url_for("approval_pending"))

            if user.must_change_password:
                if (
                    not user.temporary_password_expires_at
                    or datetime.utcnow() >= user.temporary_password_expires_at
                ):
                    flash("Your temporary password has expired. Please request another one.", "error")
                    return redirect(url_for("forgot_password"))

            session.clear()
            session["user_id"] = user.id

            if user.must_change_password:
                flash("Welcome. Please create your personal password to continue.", "warning")
                return redirect(url_for("change_temporary_password"))

            flash("Welcome back to Nexa.", "success")
            return redirect(url_for("dashboard"))

        record_login_failure("member", email)
        flash("Incorrect email or password.", "error")

    return render_template("auth/login.html")



@app.route("/change-temporary-password", methods=["GET", "POST"])
@login_required
def change_temporary_password():
    user = get_current_user()

    if user is None:
        session.clear()
        return redirect(url_for("login"))

    if not user.must_change_password:
        return redirect(url_for("dashboard"))

    if (
        not user.temporary_password_expires_at
        or datetime.utcnow() >= user.temporary_password_expires_at
    ):
        session.clear()
        flash("Your temporary password has expired. Please request another one.", "error")
        return redirect(url_for("forgot_password"))

    if request.method == "POST":
        password = request.form.get("password", "")
        confirmation = request.form.get("confirm_password", "")

        if len(password) < 8:
            flash("Your new password must contain at least 8 characters.", "error")
            return render_template("auth/change_temporary_password.html")

        if password != confirmation:
            flash("Your passwords do not match.", "error")
            return render_template("auth/change_temporary_password.html")

        user.set_password(password)
        user.must_change_password = False
        user.temporary_password_expires_at = None
        db.session.commit()

        flash("Your personal password has been saved. Welcome to Nexa!", "success")
        return redirect(url_for("dashboard"))

    return render_template("auth/change_temporary_password.html")


# --------------------------------------------------
# NEXA SUPER ADMIN AUTHENTICATION
# --------------------------------------------------

def get_current_admin():
    admin_id = session.get("admin_id")

    if not admin_id:
        return None

    return db.session.get(Admin, admin_id)


def admin_login_required(view):
    @wraps(view)
    def wrapped_view(*args, **kwargs):
        admin = get_current_admin()

        if not admin or not admin.is_active:
            session.pop("admin_id", None)
            flash("Please sign in as an administrator.", "warning")
            return redirect(url_for("admin_login"))

        return view(*args, **kwargs)

    return wrapped_view


@app.route("/admin/login", methods=["GET", "POST"])
def admin_login():
    if request.method == "POST":
        phone = request.form.get("phone", "").strip()
        password = request.form.get("password", "")

        if login_is_throttled("admin", phone):
            flash(
                "Too many unsuccessful sign-in attempts. Please try again in 15 minutes.",
                "error"
            )
            return render_template("admin/login.html")

        admin = Admin.query.filter_by(phone=phone).first()

        if admin and admin.is_active and admin.check_password(password):
            clear_login_failures("admin", phone)
            session.clear()
            session["admin_id"] = admin.id

            flash("Welcome to the Nexa Super Admin dashboard.", "success")
            return redirect(url_for("admin_dashboard"))

        record_login_failure("admin", phone)
        flash("Invalid administrator phone number or password.", "error")

    return render_template("admin/login.html")


@app.route("/admin/logout", methods=["POST"])
@admin_login_required
def admin_logout():
    session.clear()
    flash("You have been signed out of the admin dashboard.", "success")
    return redirect(url_for("admin_login"))



@app.route("/admin/dashboard")
@admin_login_required
def admin_dashboard():
    total_members = User.query.count()

    verified_members = User.query.filter_by(
        email_verified=True
    ).count()

    pending_approvals = User.query.filter_by(
        is_approved=False,
        is_suspended=False,
        application_rejected=False
    ).count()

    rejected_applications = User.query.filter_by(
        application_rejected=True
    ).count()

    approved_members = User.query.filter_by(
        is_approved=True,
        is_suspended=False
    ).count()

    suspended_members = User.query.filter_by(
        is_suspended=True
    ).count()

    pending_payments = Payment.query.filter_by(
        status="pending"
    ).count()

    pending_reports = MemberReport.query.filter_by(
        status="pending"
    ).count()

    active_statuses = Status.query.filter(
        Status.expires_at > datetime.utcnow()
    ).count()

    latest_members = User.query.order_by(
        User.created_at.desc()
    ).limit(10).all()

    return render_template(
        "admin/dashboard.html",
        total_members=total_members,
        verified_members=verified_members,
        pending_approvals=pending_approvals,
        rejected_applications=rejected_applications,
        approved_members=approved_members,
        suspended_members=suspended_members,
        pending_payments=pending_payments,
        pending_reports=pending_reports,
        active_statuses=active_statuses,
        latest_members=latest_members
    )


@app.route("/admin/statuses")
@admin_login_required
def admin_statuses():
    statuses = (
        db.session.query(Status, User)
        .join(User, Status.user_id == User.id)
        .filter(Status.expires_at > datetime.utcnow())
        .order_by(Status.uploaded_at.desc())
        .all()
    )

    status_ids = [status.id for status, member in statuses]

    def interaction_counts(model):
        if not status_ids:
            return {}
        rows = (
            db.session.query(model.status_id, db.func.count(model.id))
            .filter(model.status_id.in_(status_ids))
            .group_by(model.status_id)
            .all()
        )
        return dict(rows)

    views = interaction_counts(StatusView)
    likes = interaction_counts(StatusLike)
    comments = interaction_counts(StatusComment)

    status_metrics = {
        status.id: {
            "views": views.get(status.id, 0),
            "likes": likes.get(status.id, 0),
            "comments": comments.get(status.id, 0),
        }
        for status, member in statuses
    }

    totals = {
        "posts": len(statuses),
        "views": sum(views.values()),
        "likes": sum(likes.values()),
        "comments": sum(comments.values()),
    }

    return render_template(
        "admin/statuses.html",
        statuses=statuses,
        status_metrics=status_metrics,
        totals=totals
    )


@app.route("/admin/statuses/<int:status_id>/media")
@admin_login_required
def admin_status_media(status_id):
    status = db.session.get(Status, status_id)

    if status is None or status.expires_at <= datetime.utcnow():
        abort(404)

    if status.media_type not in {"image", "video"} or not status.filename:
        abort(404)

    filename = os.path.basename(status.filename)

    return send_from_directory(
        STATUS_UPLOAD_FOLDER,
        filename,
        as_attachment=False,
        conditional=True
    )


@app.route("/admin/statuses/<int:status_id>/delete", methods=["POST"])
@admin_login_required
def admin_delete_status(status_id):
    status = db.session.get(Status, status_id)
    if status is None:
        abort(404)

    file_path = None
    if status.filename:
        filename = os.path.basename(status.filename)
        file_path = os.path.join(STATUS_UPLOAD_FOLDER, filename)

    delete_status_interactions(status.id)
    db.session.delete(status)
    db.session.commit()

    if file_path and os.path.isfile(file_path):
        try:
            os.remove(file_path)
        except OSError:
            app.logger.exception(
                "Could not remove deleted status media file."
            )

    flash("Member status deleted successfully.", "success")
    return redirect(url_for("admin_statuses"))


# --------------------------------------------------

@app.route("/admin/members")
@admin_login_required
def admin_members():
    search = request.args.get("q", "").strip()
    status = request.args.get("status", "all")

    query = User.query

    if search:
        pattern = f"%{search}%"
        conditions = (
            User.full_name.ilike(pattern)
            | User.email.ilike(pattern)
            | User.phone.ilike(pattern)
        )

        if search.isdigit():
            conditions = conditions | (User.id == int(search))

        query = query.filter(conditions)

    if status == "pending":
        query = query.filter_by(
            is_approved=False,
            is_suspended=False,
            application_rejected=False
        )
    elif status == "rejected":
        query = query.filter_by(application_rejected=True)
    elif status == "approved":
        query = query.filter_by(
            is_approved=True,
            is_suspended=False
        )
    elif status == "suspended":
        query = query.filter_by(is_suspended=True)
    elif status == "unverified":
        query = query.filter_by(email_verified=False)

    members = query.order_by(User.created_at.desc()).all()

    return render_template(
        "admin/members.html",
        members=members,
        search=search,
        selected_status=status,
        approval_issues={
            member.id: get_member_approval_issues(member)
            for member in members
        }
    )


# --------------------------------------------------
# SUPER ADMIN: INDIVIDUAL MEMBER PROFILE
# --------------------------------------------------

@app.route("/admin/members/<int:member_id>")
@admin_login_required
def admin_member_detail(member_id):
    member = db.session.get(User, member_id)

    if member is None:
        flash("Member not found.", "error")
        return redirect(url_for("admin_members"))

    payments = Payment.query.filter(
        Payment.user_id == member.id
    ).order_by(Payment.created_at.desc()).all()

    subscription = Subscription.query.filter_by(
        user_id=member.id
    ).first()

    statuses = Status.query.filter_by(
        user_id=member.id
    ).order_by(Status.uploaded_at.desc()).all()

    reports_against = MemberReport.query.filter_by(
        reported_user_id=member.id
    ).order_by(MemberReport.created_at.desc()).all()

    reports_submitted = MemberReport.query.filter_by(
        reporter_id=member.id
    ).order_by(MemberReport.created_at.desc()).all()

    requests_sent = ConnectionRequest.query.filter_by(
        sender_id=member.id
    ).order_by(ConnectionRequest.created_at.desc()).all()

    requests_received = ConnectionRequest.query.filter_by(
        receiver_id=member.id
    ).order_by(ConnectionRequest.created_at.desc()).all()

    blocks_sent = MemberBlock.query.filter_by(
        blocker_id=member.id
    ).order_by(MemberBlock.created_at.desc()).all()

    blocks_received = MemberBlock.query.filter_by(
        blocked_id=member.id
    ).order_by(MemberBlock.created_at.desc()).all()

    notifications = Notification.query.filter_by(
        user_id=member.id
    ).order_by(Notification.created_at.desc()).limit(100).all()

    contact_unlocks_bought = ContactUnlock.query.filter_by(
        buyer_id=member.id
    ).order_by(ContactUnlock.created_at.desc()).all()

    contact_unlocks_received = ContactUnlock.query.filter_by(
        profile_owner_id=member.id
    ).order_by(ContactUnlock.created_at.desc()).all()

    messages_sent = Message.query.filter_by(
        sender_id=member.id
    ).count()

    messages_received = Message.query.filter_by(
        receiver_id=member.id
    ).count()

    message_attachments_count = MessageAttachment.query.join(
        Message,
        MessageAttachment.message_id == Message.id
    ).filter(
        or_(
            Message.sender_id == member.id,
            Message.receiver_id == member.id
        )
    ).count()

    status_likes_received = db.session.query(
        StatusLike
    ).join(
        Status,
        StatusLike.status_id == Status.id
    ).filter(
        Status.user_id == member.id
    ).count()

    status_comments_received = db.session.query(
        StatusComment
    ).join(
        Status,
        StatusComment.status_id == Status.id
    ).filter(
        Status.user_id == member.id
    ).count()

    status_views_received = db.session.query(
        StatusView
    ).join(
        Status,
        StatusView.status_id == Status.id
    ).filter(
        Status.user_id == member.id
    ).count()

    # Collect related member IDs so the administrator sees names,
    # not just database IDs.
    related_ids = set()

    related_ids.update(p.target_user_id for p in payments if p.target_user_id)
    related_ids.update(r.reporter_id for r in reports_against)
    related_ids.update(r.reported_user_id for r in reports_submitted)
    related_ids.update(r.receiver_id for r in requests_sent)
    related_ids.update(r.sender_id for r in requests_received)
    related_ids.update(b.blocked_id for b in blocks_sent)
    related_ids.update(b.blocker_id for b in blocks_received)
    related_ids.update(n.actor_id for n in notifications if n.actor_id)
    related_ids.update(u.profile_owner_id for u in contact_unlocks_bought)
    related_ids.update(u.buyer_id for u in contact_unlocks_received)

    related_users = {
        user.id: user
        for user in User.query.filter(User.id.in_(related_ids)).all()
    } if related_ids else {}

    return render_template(
        "admin/member_detail.html",
        member=member,
        payments=payments,
        subscription=subscription,
        statuses=statuses,
        reports_against=reports_against,
        reports_submitted=reports_submitted,
        requests_sent=requests_sent,
        requests_received=requests_received,
        blocks_sent=blocks_sent,
        blocks_received=blocks_received,
        notifications=notifications,
        contact_unlocks_bought=contact_unlocks_bought,
        contact_unlocks_received=contact_unlocks_received,
        related_users=related_users,
        messages_sent=messages_sent,
        messages_received=messages_received,
        message_attachments_count=message_attachments_count,
        statuses_uploaded=len(statuses),
        status_likes_received=status_likes_received,
        status_comments_received=status_comments_received,
        status_views_received=status_views_received
    )


# SUPER ADMIN: REPORT MANAGEMENT
# --------------------------------------------------

@app.route("/admin/reports")
@admin_login_required
def admin_reports():
    selected_status = request.args.get("status", "all").strip()

    allowed_statuses = {"all", "pending", "under_review", "resolved"}
    if selected_status not in allowed_statuses:
        selected_status = "all"

    query = MemberReport.query

    if selected_status != "all":
        query = query.filter_by(status=selected_status)

    reports = query.order_by(
        MemberReport.created_at.desc()
    ).all()

    member_ids = set()
    for report in reports:
        member_ids.add(report.reporter_id)
        member_ids.add(report.reported_user_id)

    members = {}
    if member_ids:
        members = {
            member.id: member
            for member in User.query.filter(User.id.in_(member_ids)).all()
        }

    counts = {
        "all": MemberReport.query.count(),
        "pending": MemberReport.query.filter_by(status="pending").count(),
        "under_review": MemberReport.query.filter_by(status="under_review").count(),
        "resolved": MemberReport.query.filter_by(status="resolved").count()
    }

    return render_template(
        "admin/reports.html",
        reports=reports,
        members=members,
        selected_status=selected_status,
        counts=counts
    )


@app.route("/admin/reports/<int:report_id>/status", methods=["POST"])
@admin_login_required
def admin_update_report_status(report_id):
    report = db.session.get(MemberReport, report_id)

    if report is None:
        flash("Report not found.", "error")
        return redirect(url_for("admin_reports"))

    new_status = request.form.get("status", "").strip()
    allowed_statuses = {"under_review", "resolved"}

    if new_status not in allowed_statuses:
        flash("Invalid report status.", "error")
        return redirect(url_for("admin_reports"))

    report.status = new_status
    db.session.commit()

    flash(f"Report #{report.id} updated successfully.", "success")
    return redirect(url_for(
        "admin_reports",
        status=request.args.get("filter", "all")
    ))


# SUPER ADMIN: MEMBER ACCOUNT CONTROLS
# --------------------------------------------------

def get_member_approval_issues(member):
    """Return every requirement a member must satisfy before approval."""
    issues = []

    required_fields = {
        "Full name": member.full_name,
        "Email address": member.email,
        "Phone number": member.phone,
        "Gender": member.gender,
        "Location": member.location,
        "Bio": member.bio,
        "Interests": member.interests,
        "Connection preference": member.connection_preference,
        "Profile photo": member.profile_photo,
    }

    for label, value in required_fields.items():
        if not str(value or "").strip():
            issues.append(f"{label} is missing.")

    if not member.email_verified:
        issues.append("Email address has not been verified.")

    if member.date_of_birth is None:
        issues.append("Date of birth is missing.")
    else:
        today = date.today()
        dob = member.date_of_birth
        age = today.year - dob.year - (
            (today.month, today.day) < (dob.month, dob.day)
        )

        if dob > today or age < 18:
            issues.append("Member must be at least 18 years old.")

    if member.gender not in ["Male", "Female", "Other"]:
        issues.append("A valid gender must be selected.")

    if len(str(member.location or "").strip()) < 2:
        issues.append("A valid location is required.")

    bio = str(member.bio or "").strip()
    if bio and not 10 <= len(bio) <= 1000:
        issues.append("Bio must contain between 10 and 1000 characters.")

    interests = str(member.interests or "").strip()
    if interests and not 3 <= len(interests) <= 500:
        issues.append("Interests must contain between 3 and 500 characters.")

    allowed_preferences = [
        "Dating",
        "Friendship",
        "Friends with benefits",
        "Casual connections",
        "Serious relationship"
    ]

    if member.connection_preference not in allowed_preferences:
        issues.append("A valid connection preference must be selected.")

    return issues


@app.route("/admin/members/<int:member_id>/approve", methods=["POST"])
@admin_login_required
def admin_approve_member(member_id):
    member = db.session.get(User, member_id)

    if member is None:
        flash("Member not found.", "error")
        return redirect(url_for("admin_members"))

    approval_issues = get_member_approval_issues(member)

    if approval_issues:
        flash(
            "This account cannot be approved yet: "
            + " ".join(approval_issues),
            "error"
        )
        return redirect(url_for("admin_member_detail", member_id=member.id))

    if member.is_suspended:
        flash("Reactivate this member before approving the account.", "warning")
        return redirect(url_for("admin_member_detail", member_id=member.id))

    if member.application_rejected:
        flash("This application was previously rejected.", "warning")
        return redirect(url_for("admin_member_detail", member_id=member.id))

    if member.is_approved:
        flash("This member is already approved.", "info")
        return redirect(url_for("admin_member_detail", member_id=member.id))

    member.is_approved = True
    db.session.commit()

    email_sent = send_nexa_email(
        member.email,
        "Your Nexa application has been approved",
        (
            f"Hello {member.full_name},\n\n"
            "Good news! Your Nexa membership application has been approved "
            "by our Super Admin. You can now sign in and access your account.\n\n"
            f"Sign in here: {url_for('login', _external=True)}\n\n"
            "Welcome to Nexa!"
        )
    )

    if email_sent:
        flash(f"{member.full_name}'s account has been approved and an email notification was sent.", "success")
    else:
        app.logger.error("Approval email could not be sent for member ID %s.", member.id)
        flash(f"{member.full_name}'s account is approved, but the notification email could not be sent.", "warning")

    return redirect(url_for("admin_member_detail", member_id=member.id))


@app.route("/admin/members/<int:member_id>/reject", methods=["POST"])
@admin_login_required
def admin_reject_member(member_id):
    member = db.session.get(User, member_id)

    if member is None:
        flash("Member not found.", "error")
        return redirect(url_for("admin_members"))

    if not member.email_verified:
        flash("Verify the applicant's email before making an application decision.", "warning")
        return redirect(url_for("admin_member_detail", member_id=member.id))

    if member.is_approved or member.is_suspended or member.application_rejected:
        flash("This account is not eligible for rejection.", "warning")
        return redirect(url_for("admin_member_detail", member_id=member.id))

    reason = request.form.get("reason", "").strip()

    if not reason:
        flash("Please provide a rejection reason.", "error")
        return redirect(url_for("admin_member_detail", member_id=member.id))

    member.is_approved = False
    member.application_rejected = True
    member.application_rejection_reason = reason[:500]
    member.application_rejected_at = datetime.utcnow()
    db.session.commit()

    email_sent = send_nexa_email(
        member.email,
        "Update on your Nexa application",
        (
            f"Hello {member.full_name},\n\n"
            "Thank you for your interest in joining Nexa and for taking "
            "the time to complete your application. After reviewing your "
            "application, our Super Admin has decided not to approve it "
            "at this time.\n\n"
            f"Reason: {reason[:500]}\n\n"
            "If you believe this decision needs clarification, please "
            "contact Nexa support.\n\n"
            "Nexa Administration"
        )
    )

    if email_sent:
        flash(f"{member.full_name}'s application was rejected and an email notification was sent.", "success")
    else:
        app.logger.error("Rejection email could not be sent for member ID %s.", member.id)
        flash(f"{member.full_name}'s application was rejected, but the notification email could not be sent.", "warning")

    return redirect(url_for("admin_member_detail", member_id=member.id))


@app.route("/admin/members/<int:member_id>/suspend", methods=["POST"])
@admin_login_required
def admin_suspend_member(member_id):
    member = db.session.get(User, member_id)

    if member is None:
        flash("Member not found.", "error")
        return redirect(url_for("admin_members"))

    reason = request.form.get("reason", "").strip()

    if not reason:
        flash("Please provide a suspension reason.", "error")
        return redirect(url_for("admin_member_detail", member_id=member.id))

    member.is_suspended = True
    member.is_approved = False
    member.suspension_reason = reason[:500]
    member.suspended_at = datetime.utcnow()

    db.session.commit()

    flash(f"{member.full_name}'s account has been suspended.", "success")
    return redirect(url_for("admin_member_detail", member_id=member.id))


@app.route("/admin/members/<int:member_id>/reactivate", methods=["POST"])
@admin_login_required
def admin_reactivate_member(member_id):
    member = db.session.get(User, member_id)

    if member is None:
        flash("Member not found.", "error")
        return redirect(url_for("admin_members"))

    member.is_suspended = False
    member.is_approved = True
    member.suspension_reason = None
    member.suspended_at = None

    db.session.commit()

    flash(f"{member.full_name}'s account has been reactivated.", "success")
    return redirect(url_for("admin_member_detail", member_id=member.id))


@app.route("/admin/members/<int:member_id>/delete", methods=["POST"])
@admin_login_required
def admin_delete_member(member_id):
    member = db.session.get(User, member_id)

    if member is None:
        flash("Member not found.", "error")
        return redirect(url_for("admin_members"))

    confirmation = request.form.get("confirmation", "").strip()

    if confirmation != member.full_name:
        flash(
            "The member's full name did not match. No account was deleted.",
            "error"
        )
        return redirect(url_for("admin_member_detail", member_id=member.id))

    member_id_to_delete = member.id
    member_name = member.full_name

    try:
        # Collect the member's profile photo.
        profile_photo_path = None

        if member.profile_photo:
            profile_photo_path = os.path.join(
                UPLOAD_FOLDER,
                os.path.basename(member.profile_photo)
            )

        # Collect all statuses and their media files.
        statuses = Status.query.filter_by(user_id=member.id).all()
        status_file_paths = []

        for status in statuses:
            if status.filename:
                status_file_paths.append(
                    os.path.join(
                        STATUS_UPLOAD_FOLDER,
                        os.path.basename(status.filename)
                    )
                )

            delete_status_interactions(status.id)

        # Collect the member's voice attachments.
        member_messages = Message.query.filter(
            or_(
                Message.sender_id == member.id,
                Message.receiver_id == member.id
            )
        ).all()

        message_ids = [message.id for message in member_messages]

        voice_file_paths = []

        if message_ids:
            attachments = MessageAttachment.query.filter(
                MessageAttachment.message_id.in_(message_ids)
            ).all()

            for attachment in attachments:
                if attachment.filename:
                    voice_file_paths.append(
                        os.path.join(
                            VOICE_UPLOAD_FOLDER,
                            os.path.basename(attachment.filename)
                        )
                    )

            MessageAttachment.query.filter(
                MessageAttachment.message_id.in_(message_ids)
            ).delete(synchronize_session=False)

        # Remove reports submitted by or against this member.
        MemberReport.query.filter(
            or_(
                MemberReport.reporter_id == member.id,
                MemberReport.reported_user_id == member.id
            )
        ).delete(synchronize_session=False)

        # Remove connections.
        ConnectionRequest.query.filter(
            or_(
                ConnectionRequest.sender_id == member.id,
                ConnectionRequest.receiver_id == member.id
            )
        ).delete(synchronize_session=False)

        # Remove blocks.
        MemberBlock.query.filter(
            or_(
                MemberBlock.blocker_id == member.id,
                MemberBlock.blocked_id == member.id
            )
        ).delete(synchronize_session=False)

        # Remove notifications.
        Notification.query.filter(
            or_(
                Notification.user_id == member.id,
                Notification.actor_id == member.id
            )
        ).delete(synchronize_session=False)

        # Remove payments and associated contact unlocks.
                # Remove payments where the member is the payer or target.
        affected_payments = Payment.query.filter(
            or_(
                Payment.user_id == member.id,
                Payment.target_user_id == member.id
            )
        ).all()

        payment_ids = [payment.id for payment in affected_payments]

        if payment_ids:
            ContactUnlock.query.filter(
                ContactUnlock.payment_id.in_(payment_ids)
            ).delete(synchronize_session=False)

        ContactUnlock.query.filter(
            or_(
                ContactUnlock.buyer_id == member.id,
                ContactUnlock.profile_owner_id == member.id
            )
        ).delete(synchronize_session=False)

        Payment.query.filter(
            or_(
                Payment.user_id == member.id,
                Payment.target_user_id == member.id
            )
        ).delete(synchronize_session=False)
        # Remove any subscription.
        Subscription.query.filter_by(user_id=member.id).delete(
            synchronize_session=False
        )

        # Remove messages involving this member.
        Message.query.filter(
            or_(
                Message.sender_id == member.id,
                Message.receiver_id == member.id
            )
        ).delete(synchronize_session=False)

        # Remove status records.
        Status.query.filter_by(user_id=member.id).delete(
            synchronize_session=False
        )

        # Remove any remaining interactions made by this member.
        StatusView.query.filter_by(viewer_id=member.id).delete(
            synchronize_session=False
        )

        StatusLike.query.filter_by(user_id=member.id).delete(
            synchronize_session=False
        )

        StatusComment.query.filter_by(user_id=member.id).delete(
            synchronize_session=False
        )

        # Finally remove the member.
        db.session.delete(member)
        db.session.commit()

    except Exception:
        db.session.rollback()
        app.logger.exception(
            "Could not delete member ID %s.",
            member_id_to_delete
        )
        flash("Member deletion failed. No changes were committed.", "error")
        return redirect(
            url_for("admin_member_detail", member_id=member_id_to_delete)
        )

    # Delete uploaded files after the database transaction succeeds.
    files_to_delete = (
        [profile_photo_path]
        + status_file_paths
        + voice_file_paths
    )

    for file_path in files_to_delete:
        if file_path and os.path.isfile(file_path):
            try:
                os.remove(file_path)
            except OSError:
                app.logger.exception(
                    "Could not remove member media file: %s",
                    file_path
                )

    app.logger.warning(
        "Super Admin ID %s permanently deleted member ID %s (%s).",
        session.get("admin_id"),
        member_id_to_delete,
        member_name
    )

    flash(f"{member_name}'s account has been permanently deleted.", "success")
    return redirect(url_for("admin_members"))
# PASSWORD RESET
# --------------------------------------------------

@app.route("/forgot-password", methods=["GET", "POST"])
def forgot_password():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        user = User.query.filter_by(email=email).first()

        if user:
            old_password_hash = user.password_hash
            old_must_change = user.must_change_password
            old_expiry = user.temporary_password_expires_at
            old_reset_hash = user.password_reset_token_hash

            temporary_password = secrets.token_urlsafe(12)

            user.set_password(temporary_password)
            user.must_change_password = True
            user.temporary_password_expires_at = datetime.utcnow() + timedelta(minutes=30)
            user.password_reset_token_hash = None

            try:
                db.session.commit()

                body = (
                    f"Hello {user.full_name},\n\n"
                    "We received a request to recover your Nexa account.\n\n"
                    "Your temporary password is:\n\n"
                    f"{temporary_password}\n\n"
                    "Sign in using this password within 30 minutes. "
                    "Nexa will require you to create a new personal password "
                    "immediately after signing in.\n\n"
                    "If you did not request this, please contact Nexa support.\n\n"
                    "Nexa Team"
                )

                email_sent = send_nexa_email(
                    user.email,
                    "Your temporary Nexa password",
                    body
                )

                if not email_sent:
                    user.password_hash = old_password_hash
                    user.must_change_password = old_must_change
                    user.temporary_password_expires_at = old_expiry
                    user.password_reset_token_hash = old_reset_hash
                    db.session.commit()
                    app.logger.error("Temporary password email delivery failed.")

            except Exception:
                db.session.rollback()
                app.logger.exception("Temporary password recovery failed.")

        flash(
            "If an account exists with that email, recovery instructions "
            "will be sent.",
            "info"
        )
        return redirect(url_for("login"))

    return render_template("auth/forgot_password.html")


@app.route("/reset-password/<token>", methods=["GET", "POST"])
def reset_password(token):
    try:
        data = email_serializer.loads(
            token,
            salt="nexa-password-reset",
            max_age=1800
        )
    except SignatureExpired:
        flash("This password reset link has expired. Request another one.", "error")
        return redirect(url_for("forgot_password"))
    except BadSignature:
        flash("This password reset link is invalid.", "error")
        return redirect(url_for("forgot_password"))

    user = db.session.get(User, data.get("user_id"))

    if user is None or user.email != data.get("email"):
        flash("This password reset link is invalid.", "error")
        return redirect(url_for("forgot_password"))

    token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()

    if user.password_reset_token_hash != token_hash:
        flash("This password reset link has already been used or replaced.", "error")
        return redirect(url_for("forgot_password"))

    if request.method == "POST":
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")

        if len(password) < 8:
            flash("Password must contain at least 8 characters.", "error")
            return render_template("auth/reset_password.html", token=token)

        if password != confirm_password:
            flash("Your passwords do not match.", "error")
            return render_template("auth/reset_password.html", token=token)

        user.set_password(password)
        user.password_reset_token_hash = None
        user.must_change_password = False
        user.temporary_password_expires_at = None
        db.session.commit()

        flash("Your password has been changed. You can now sign in.", "success")
        return redirect(url_for("login"))

    return render_template("auth/reset_password.html", token=token)


# DASHBOARD
# --------------------------------------------------

@app.route("/dashboard")
@login_required
def dashboard():
    user = get_current_user()

    if user is None:
        session.clear()
        return redirect(url_for("login"))

    membership = get_membership_status(user)

    pending_request_count = ConnectionRequest.query.filter_by(
        receiver_id=user.id,
        status="pending"
    ).count()

    unread_notification_count = Notification.query.filter_by(
        user_id=user.id,
        is_read=False
    ).count()

    return render_template(
        "dashboard.html",
        user=user,
        membership=membership,
        pending_request_count=pending_request_count,
        unread_notification_count=unread_notification_count,
        profile_complete=is_profile_complete(user),
        trial_days_remaining=(
            membership["days_remaining"]
            if membership["type"] == "trial"
            else 0
        )
    )


# --------------------------------------------------
# NEXA STATUS
# --------------------------------------------------

def delete_status_interactions(status_id):
    """Remove all interaction records belonging to a Status."""
    StatusView.query.filter_by(status_id=status_id).delete(
        synchronize_session=False
    )
    StatusLike.query.filter_by(status_id=status_id).delete(
        synchronize_session=False
    )
    StatusComment.query.filter_by(status_id=status_id).delete(
        synchronize_session=False
    )


def cleanup_expired_statuses():
    """Delete expired Status records and their private media files."""
    now = datetime.utcnow()

    expired_statuses = Status.query.filter(
        Status.expires_at <= now
    ).all()

    for status in expired_statuses:
        if status.filename:
            filename = os.path.basename(status.filename)
            file_path = os.path.join(STATUS_UPLOAD_FOLDER, filename)

            if os.path.isfile(file_path):
                try:
                    os.remove(file_path)
                except OSError:
                    app.logger.exception(
                        "Could not delete expired Status media."
                    )

        delete_status_interactions(status.id)
        db.session.delete(status)

    if expired_statuses:
        db.session.commit()


@app.route("/status")
@login_required
def status_feed():
    current_user = get_current_user()

    if current_user is None:
        session.clear()
        return redirect(url_for("login"))

    cleanup_expired_statuses()

    # Collect members who have blocked the current member,
    # or whom the current member has blocked.
    blocks = MemberBlock.query.filter(
        or_(
            MemberBlock.blocker_id == current_user.id,
            MemberBlock.blocked_id == current_user.id
        )
    ).all()

    blocked_member_ids = set()

    for block in blocks:
        if block.blocker_id == current_user.id:
            blocked_member_ids.add(block.blocked_id)
        else:
            blocked_member_ids.add(block.blocker_id)

    now = datetime.utcnow()

    records = (
        db.session.query(Status, User)
        .join(User, Status.user_id == User.id)
        .filter(
            Status.expires_at > now,
            User.email_verified.is_(True)
        )
        .order_by(Status.uploaded_at.desc())
        .all()
    )

    grouped = {}

    for status, member in records:

        if member.id in blocked_member_ids:
            continue

        if member.id not in grouped:
            grouped[member.id] = {
                "member": member,
                "statuses": []
            }

        grouped[member.id]["statuses"].append(status)

    # Always display the current member's Status first,
    # even when they have not uploaded anything yet.
    own_group = grouped.pop(
        current_user.id,
        {
            "member": current_user,
            "statuses": []
        }
    )

    other_groups = list(grouped.values())

    # Members with the newest Status updates appear first.
    other_groups.sort(
        key=lambda group: group["statuses"][0].uploaded_at,
        reverse=True
    )

    status_groups = [own_group] + other_groups

    viewed_status_ids = {
        row[0]
        for row in db.session.query(StatusView.status_id).filter_by(
            viewer_id=current_user.id
        ).all()
    }

    for group in status_groups:
        group["all_viewed"] = bool(group["statuses"]) and all(
            status.id in viewed_status_ids
            for status in group["statuses"]
        )

    return render_template(
        "status.html",
        user=current_user,
        status_groups=status_groups,
        viewed_status_ids=viewed_status_ids,
        now=now
    )



@app.route("/status/<int:status_id>/view", methods=["POST"])
@login_required
def record_status_view(status_id):
    current_user = get_current_user()

    if current_user is None:
        abort(401)

    status = db.session.get(Status, status_id)

    if status is None or status.expires_at <= datetime.utcnow():
        abort(404)

    if status.user_id == current_user.id:
        return "", 204

    owner = db.session.get(User, status.user_id)

    if owner is None or not owner.email_verified:
        abort(404)

    if members_blocked_either_way(current_user.id, status.user_id):
        abort(404)

    existing_view = StatusView.query.filter_by(
        status_id=status.id,
        viewer_id=current_user.id
    ).first()

    if existing_view is None:
        db.session.add(
            StatusView(
                status_id=status.id,
                viewer_id=current_user.id
            )
        )
        db.session.commit()

    return "", 204



def get_accessible_status(status_id, current_user):
    status = db.session.get(Status, status_id)

    if status is None or status.expires_at <= datetime.utcnow():
        abort(404)

    owner = db.session.get(User, status.user_id)

    if owner is None or not owner.email_verified:
        abort(404)

    if members_blocked_either_way(current_user.id, owner.id):
        abort(404)

    return status, owner


@app.route("/status/<int:status_id>/interactions", methods=["GET"])
@login_required
def get_status_interactions(status_id):
    current_user = get_current_user()

    if current_user is None:
        abort(401)

    status, owner = get_accessible_status(status_id, current_user)

    like_rows = (
        db.session.query(StatusLike, User)
        .join(User, User.id == StatusLike.user_id)
        .filter(StatusLike.status_id == status.id)
        .order_by(StatusLike.created_at.desc())
        .all()
    )

    comment_rows = (
        db.session.query(StatusComment, User)
        .join(User, User.id == StatusComment.user_id)
        .filter(StatusComment.status_id == status.id)
        .order_by(StatusComment.created_at.asc())
        .all()
    )

    viewers = []

    if owner.id == current_user.id:
        viewer_rows = (
            db.session.query(StatusView, User)
            .join(User, User.id == StatusView.viewer_id)
            .filter(StatusView.status_id == status.id)
            .order_by(StatusView.viewed_at.desc())
            .all()
        )

        viewers = [
            {
                "name": member.full_name,
                "viewed_at": view.viewed_at.strftime("%d %b, %I:%M %p")
            }
            for view, member in viewer_rows
        ]

    return jsonify({
        "like_count": len(like_rows),
        "liked_by_me": any(
            like.user_id == current_user.id
            for like, member in like_rows
        ),
        "likes": [
            {"name": member.full_name}
            for like, member in like_rows
        ],
        "comment_count": len(comment_rows),
        "comments": [
            {
                "name": member.full_name,
                "comment": comment.comment,
                "created_at": comment.created_at.strftime("%d %b, %I:%M %p")
            }
            for comment, member in comment_rows
        ],
        "viewer_count": StatusView.query.filter_by(
            status_id=status.id
        ).count(),
        "viewers": viewers,
        "can_see_viewers": owner.id == current_user.id
    })


@app.route("/status/<int:status_id>/like", methods=["POST"])
@login_required
def toggle_status_like(status_id):
    current_user = get_current_user()

    if current_user is None:
        abort(401)

    status, owner = get_accessible_status(status_id, current_user)

    existing_like = StatusLike.query.filter_by(
        status_id=status.id,
        user_id=current_user.id
    ).first()

    if existing_like:
        db.session.delete(existing_like)
        liked = False
    else:
        db.session.add(
            StatusLike(
                status_id=status.id,
                user_id=current_user.id
            )
        )
        liked = True

    db.session.commit()

    like_count = StatusLike.query.filter_by(
        status_id=status.id
    ).count()

    return jsonify({
        "liked": liked,
        "like_count": like_count
    })


@app.route("/status/<int:status_id>/comment", methods=["POST"])
@login_required
@profile_complete_required
@subscription_required
def comment_on_status(status_id):
    current_user = get_current_user()

    if current_user is None:
        abort(401)

    status, owner = get_accessible_status(status_id, current_user)

    if owner.id == current_user.id:
        return jsonify({"error": "You cannot reply to your own status."}), 400

    if not members_are_connected(current_user.id, owner.id):
        return jsonify({
            "error": "You must be connected to reply to this status."
        }), 403

    if members_have_blocked_each_other(current_user.id, owner.id):
        abort(403)

    reply_text = request.form.get("comment", "").strip()

    if not reply_text:
        return jsonify({"error": "Please enter a reply."}), 400

    if len(reply_text) > 2000:
        return jsonify({
            "error": "Replies cannot exceed 2,000 characters."
        }), 400

    new_message = Message(
        sender_id=current_user.id,
        receiver_id=owner.id,
        body=f"Replied to your status: {reply_text}"
    )

    new_notification = Notification(
        user_id=owner.id,
        actor_id=current_user.id,
        notification_type="new_message",
        message=f"{current_user.full_name} replied to your status.",
        target_url=url_for("conversation", member_id=current_user.id),
        is_read=False
    )

    db.session.add(new_message)
    db.session.add(new_notification)
    db.session.commit()

    return jsonify({
        "success": True,
        "message": "Your reply was sent privately."
    }), 201


def send_admin_member_activity_notification(user, action, details):
    if not ADMIN_EMAIL:
        app.logger.error("Admin email is not configured.")
        return False

    message = [
        "A member activity has occurred on Nexa.",
        "",
        f"Member name: {user.full_name}",
        f"Member email: {user.email}",
        f"Activity: {action}",
        f"Details: {details}",
        f"Time (UTC): {datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S')}",
        "",
        "Nexa Administration"
    ]

    return send_nexa_email(
        ADMIN_EMAIL,
        f"Nexa member activity: {action}",
        "\n".join(message)
    )


@app.route("/status/upload", methods=["POST"])
@login_required
@profile_complete_required
def upload_status():
    current_user = get_current_user()

    if current_user is None:
        session.clear()
        return redirect(url_for("login"))

    cleanup_expired_statuses()

    uploaded_files = [
        media
        for media in request.files.getlist("media_files")
        if media and media.filename
    ]

    text_content = request.form.get("text_content", "").strip()
    caption = request.form.get("caption", "").strip()
    background_color = request.form.get(
        "background_color", "#5631A8"
    ).strip().upper()

    allowed_backgrounds = {
        "#5631A8", "#7B2CBF", "#C2185B",
        "#D35400", "#167D63", "#2457A7",
        "#202124", "#8A6D1D"
    }

    if background_color not in allowed_backgrounds:
        background_color = "#5631A8"

    if not uploaded_files and not text_content:
        flash("Write a Status message or select a picture or video.", "error")
        return redirect(url_for("status_feed"))

    if len(text_content) > 1000 or len(caption) > 500:
        flash("Status text is too long. Please shorten your message.", "error")
        return redirect(url_for("status_feed"))

    if len(uploaded_files) > 20:
        flash("You can upload a maximum of 20 files at once.", "error")
        return redirect(url_for("status_feed"))

    saved_files = []
    new_statuses = []
    now = datetime.utcnow()

    allowed_image_formats = {
        "JPEG": ".jpg",
        "PNG": ".png",
        "WEBP": ".webp"
    }

    allowed_video_extensions = {
        ".mp4", ".mov", ".m4v", ".webm", ".3gp", ".avi", ".mkv"
    }

    try:
        if text_content:
            new_statuses.append(
                Status(
                    user_id=current_user.id,
                    filename="",
                    media_type="text",
                    text_content=text_content,
                    caption=None,
                    background_color=background_color,
                    duration_seconds=0.0,
                    uploaded_at=now,
                    expires_at=now + timedelta(hours=24)
                )
            )

        for media in uploaded_files:

            original_name = secure_filename(media.filename)
            extension = os.path.splitext(original_name)[1].lower()

            temporary_name = f".{uuid.uuid4().hex}.upload"
            temporary_path = os.path.join(
                STATUS_UPLOAD_FOLDER,
                temporary_name
            )

            media.save(temporary_path)
            saved_files.append(temporary_path)

            file_size = os.path.getsize(temporary_path)

            if file_size <= 0:
                raise ValueError("One of your selected files is empty.")

            if file_size > STATUS_MAX_FILE_SIZE:
                raise ValueError(
                    "Each Status file must be 25 MB or smaller."
                )

            media_type = None
            duration = 0.0
            final_extension = None

            if extension in {".jpg", ".jpeg", ".png", ".webp"}:

                try:
                    with Image.open(temporary_path) as image:
                        image_format = image.format
                        image.verify()

                    if image_format not in allowed_image_formats:
                        raise ValueError("Unsupported picture format.")

                    media_type = "image"
                    final_extension = allowed_image_formats[image_format]

                except (OSError, Image.DecompressionBombError):
                    raise ValueError(
                        "One of your pictures is invalid or damaged."
                    )

            elif extension in allowed_video_extensions:

                media_type = "video"
                duration = get_video_duration(temporary_path)

                if duration is None:
                    raise ValueError(
                        "One of your videos could not be read."
                    )

                if duration > STATUS_MAX_VIDEO_DURATION:
                    raise ValueError(
                        "Videos must not exceed 25 seconds."
                    )

                final_extension = extension

            else:
                raise ValueError(
                    "Unsupported file. Use JPEG, PNG, WEBP, MP4, MOV, "
                    "M4V, WEBM, 3GP, AVI or MKV."
                )

            final_name = f"{uuid.uuid4().hex}{final_extension}"
            final_path = os.path.join(
                STATUS_UPLOAD_FOLDER,
                final_name
            )

            os.replace(temporary_path, final_path)

            saved_files.remove(temporary_path)
            saved_files.append(final_path)

            new_statuses.append(
                Status(
                    user_id=current_user.id,
                    filename=final_name,
                    media_type=media_type,
                    text_content=None,
                    caption=caption or None,
                    background_color=background_color,
                    duration_seconds=duration,
                    uploaded_at=now,
                    expires_at=now + timedelta(hours=24)
                )
            )

        db.session.add_all(new_statuses)
        db.session.commit()

    except ValueError as error:
        db.session.rollback()

        for file_path in saved_files:
            if os.path.isfile(file_path):
                os.remove(file_path)

        flash(str(error), "error")
        return redirect(url_for("status_feed"))

    except Exception:
        db.session.rollback()

        for file_path in saved_files:
            if os.path.isfile(file_path):
                os.remove(file_path)

        app.logger.exception("Status upload failed.")
        flash("Your Status upload failed. Please try again.", "error")
        return redirect(url_for("status_feed"))

    try:
        media_types = sorted({
            item.media_type for item in new_statuses
        })

        send_admin_member_activity_notification(
            current_user,
            "Status uploaded",
            f"Uploaded {len(new_statuses)} Status item(s). "
            f"Content types: {', '.join(media_types)}."
        )
    except Exception:
        app.logger.exception(
            "Could not send Status upload admin notification."
        )

    flash(
        f"{len(new_statuses)} Status item(s) uploaded successfully.",
        "success"
    )

    return redirect(url_for("status_feed"))


@app.route("/status/<int:status_id>/delete", methods=["POST"])
@login_required
def delete_status(status_id):
    current_user = get_current_user()

    status = db.session.get(Status, status_id)

    if status is None or status.user_id != current_user.id:
        abort(404)

    file_path = None

    if status.filename:
        filename = os.path.basename(status.filename)
        file_path = os.path.join(STATUS_UPLOAD_FOLDER, filename)

    deleted_media_type = status.media_type or "unknown"

    delete_status_interactions(status.id)
    db.session.delete(status)
    db.session.commit()

    try:
        send_admin_member_activity_notification(
            current_user,
            "Status deleted",
            f"Deleted a {deleted_media_type} Status item."
        )
    except Exception:
        app.logger.exception(
            "Could not send Status deletion admin notification."
        )

    if file_path and os.path.isfile(file_path):
        try:
            os.remove(file_path)
        except OSError:
            app.logger.exception("Could not delete Status media.")

    flash("Your Status has been deleted.", "success")
    return redirect(url_for("status_feed"))


@app.route("/status/media/<int:status_id>")
@login_required
def view_status_media(status_id):
    current_user = get_current_user()

    status = db.session.get(Status, status_id)

    if status is None:
        abort(404)

    if status.expires_at <= datetime.utcnow():
        abort(404)

    if members_blocked_either_way(
        current_user.id,
        status.user_id
    ):
        abort(404)

    owner = db.session.get(User, status.user_id)

    if owner is None or not owner.email_verified:
        abort(404)

    if status.media_type not in {"image", "video"} or not status.filename:
        abort(404)

    filename = os.path.basename(status.filename)

    return send_from_directory(
        STATUS_UPLOAD_FOLDER,
        filename,
        as_attachment=False,
        conditional=True
    )


# --------------------------------------------------
# PRIVATE MESSAGING
# --------------------------------------------------

def members_are_connected(first_id, second_id):
    return ConnectionRequest.query.filter(
        ConnectionRequest.status == "accepted",
        or_(
            and_(
                ConnectionRequest.sender_id == first_id,
                ConnectionRequest.receiver_id == second_id
            ),
            and_(
                ConnectionRequest.sender_id == second_id,
                ConnectionRequest.receiver_id == first_id
            )
        )
    ).first() is not None


def members_have_blocked_each_other(first_id, second_id):
    return MemberBlock.query.filter(
        or_(
            and_(
                MemberBlock.blocker_id == first_id,
                MemberBlock.blocked_id == second_id
            ),
            and_(
                MemberBlock.blocker_id == second_id,
                MemberBlock.blocked_id == first_id
            )
        )
    ).first() is not None


@app.route("/messages")
@login_required
@profile_complete_required
@subscription_required
def message_inbox():
    current_user = get_current_user()

    accepted = ConnectionRequest.query.filter(
        ConnectionRequest.status == "accepted",
        or_(
            ConnectionRequest.sender_id == current_user.id,
            ConnectionRequest.receiver_id == current_user.id
        )
    ).all()

    member_ids = set()

    for connection in accepted:
        other_id = (
            connection.receiver_id
            if connection.sender_id == current_user.id
            else connection.sender_id
        )

        if not members_have_blocked_each_other(current_user.id, other_id):
            member_ids.add(other_id)

    connections = []

    for member_id in member_ids:
        member = db.session.get(User, member_id)

        if member is None:
            continue

        last_message = Message.query.filter(
            or_(
                and_(
                    Message.sender_id == current_user.id,
                    Message.receiver_id == member_id
                ),
                and_(
                    Message.sender_id == member_id,
                    Message.receiver_id == current_user.id
                )
            )
        ).order_by(Message.created_at.desc()).first()

        unread_count = Message.query.filter_by(
            sender_id=member_id,
            receiver_id=current_user.id,
            read_at=None
        ).count()

        connections.append({
            "member": member,
            "last_message": last_message,
            "unread_count": unread_count
        })

    connections.sort(
        key=lambda item: item["last_message"].created_at
        if item["last_message"] else datetime.min,
        reverse=True
    )

    return render_template("messages.html", connections=connections)


@app.route("/messages/<int:member_id>", methods=["GET", "POST"])
@login_required
@profile_complete_required
@subscription_required
def conversation(member_id):
    current_user = get_current_user()

    if member_id == current_user.id:
        abort(404)

    member = db.session.get(User, member_id)

    if member is None:
        abort(404)

    if not members_are_connected(current_user.id, member_id):
        abort(403)

    if members_have_blocked_each_other(current_user.id, member_id):
        abort(403)

    if request.method == "POST":
        body = request.form.get("body", "").strip()

        if not body:
            flash("Please enter a message.", "error")
            return redirect(url_for("conversation", member_id=member_id))

        if len(body) > 2000:
            flash("Messages cannot exceed 2,000 characters.", "error")
            return redirect(url_for("conversation", member_id=member_id))

        new_message = Message(
            sender_id=current_user.id,
            receiver_id=member_id,
            body=body
        )

        new_notification = Notification(
            user_id=member_id,
            actor_id=current_user.id,
            notification_type="new_message",
            message=f"You have a new message from {current_user.full_name}.",
            target_url=url_for("conversation", member_id=current_user.id),
            is_read=False
        )

        db.session.add(new_message)
        db.session.add(new_notification)
        db.session.commit()

        try:
            send_admin_member_activity_notification(
                current_user,
                "Private message sent",
                f"Sent a private message to {member.full_name} "
                f"(member ID: {member.id}). "
                "Message content is not included for privacy."
            )
        except Exception:
            app.logger.exception(
                "Could not send private message admin notification."
            )

        return redirect(url_for("conversation", member_id=member_id))

    messages = Message.query.filter(
        or_(
            and_(
                Message.sender_id == current_user.id,
                Message.receiver_id == member_id
            ),
            and_(
                Message.sender_id == member_id,
                Message.receiver_id == current_user.id
            )
        )
    ).order_by(Message.created_at.asc()).all()

    unread = Message.query.filter_by(
        sender_id=member_id,
        receiver_id=current_user.id,
        read_at=None
    ).all()

    for item in unread:
        item.read_at = datetime.utcnow()

    if unread:
        db.session.commit()

    return render_template(
        "conversation.html",
        member=member,
        messages=messages,
        current_user=current_user
    )


# NOTIFICATIONS
# --------------------------------------------------

@app.route("/notifications")
@login_required
def notifications():
    current_user = get_current_user()

    user_notifications = Notification.query.filter_by(
        user_id=current_user.id
    ).order_by(
        Notification.created_at.desc()
    ).all()

    unread_count = Notification.query.filter_by(
        user_id=current_user.id,
        is_read=False
    ).count()

    return render_template(
        "notifications.html",
        notifications=user_notifications,
        unread_count=unread_count
    )


@app.route("/notifications/read/<int:notification_id>", methods=["POST"])
@login_required
def read_notification(notification_id):
    current_user = get_current_user()

    notification = Notification.query.filter_by(
        id=notification_id,
        user_id=current_user.id
    ).first()

    if notification is None:
        flash("Notification not found.", "error")
        return redirect(url_for("notifications"))

    notification.is_read = True
    db.session.commit()

    target = notification.target_url or url_for("notifications")

    # Only allow internal application links.
    if not target.startswith("/") or target.startswith("//"):
        target = url_for("notifications")

    return redirect(target)


# PROFILE
# --------------------------------------------------

@app.route("/profile", methods=["GET", "POST"])
@login_required
def profile():
    user = get_current_user()

    if user is None:
        session.clear()
        return redirect(url_for("login"))

    if request.method == "POST":

        original_profile_values = {
            "Gender": user.gender,
            "Location": user.location,
            "About Me": user.bio,
            "Interests": user.interests,
            "Connection preference": user.connection_preference,
            "Contact-sharing preference": user.contact_sharing_enabled,
            "Profile photo": user.profile_photo
        }

        user.gender = request.form.get(
            "gender", ""
        ).strip()

        user.location = request.form.get(
            "location", ""
        ).strip()

        user.bio = request.form.get(
            "bio", ""
        ).strip()[:1000]

        user.interests = request.form.get(
            "interests", ""
        ).strip()[:500]

        allowed_preferences = [
            "Dating",
            "Friendship",
            "Friends with benefits",
            "Casual connections",
            "Serious relationship"
        ]

        preference = request.form.get(
            "connection_preference", ""
        )

        if preference not in allowed_preferences:
            flash("Please select a valid connection preference.", "error")
            return redirect(url_for("profile"))

        user.connection_preference = preference

        if user.gender not in ["Male", "Female", "Other"]:
            flash("Please select your gender.", "error")
            return redirect(url_for("profile"))

        if not user.location or len(user.location) < 2:
            flash("Please enter your correct city and state.", "error")
            return redirect(url_for("profile"))

        if len(user.bio) < 10:
            flash("Your About Me section must contain at least 10 characters.", "error")
            return redirect(url_for("profile"))

        if len(user.interests) < 3:
            flash("Please enter your interests.", "error")
            return redirect(url_for("profile"))

        photo = request.files.get("profile_photo")
        if not user.profile_photo and (not photo or not photo.filename):
            flash("Please upload a clear profile photo.", "error")
            return redirect(url_for("profile"))

        user.contact_sharing_enabled = (
            request.form.get("contact_sharing_enabled") == "yes"
        )

        photo = request.files.get("profile_photo")
        old_photo_to_delete = None

        if photo and photo.filename:
            try:
                image = Image.open(photo.stream)
                image.verify()

                photo.stream.seek(0)
                image = Image.open(photo.stream)

                if image.format not in ["JPEG", "PNG", "WEBP"]:
                    raise ValueError("Unsupported image format.")

                if image.width < 400 or image.height < 400:
                    raise ValueError("Image must be at least 400 by 400 pixels.")

                extension = {
                    "JPEG": ".jpg",
                    "PNG": ".png",
                    "WEBP": ".webp"
                }[image.format]

                old_photo_to_delete = user.profile_photo
                user.profile_photo = store_profile_photo(
                    photo, extension
                )

            except Exception:
                db.session.rollback()

                flash(
                    "Please upload a valid JPG, PNG or WEBP image.",
                    "error"
                )

                return redirect(url_for("profile"))

        if not is_profile_complete(user):
            db.session.rollback()
            flash(
                "Your profile is incomplete. Check every required field "
                "and upload a valid photo of at least 400 by 400 pixels.",
                "error"
            )
            return redirect(url_for("profile"))

        db.session.commit()

        if old_photo_to_delete and old_photo_to_delete != user.profile_photo:
            try:
                delete_profile_photo(old_photo_to_delete)
            except Exception:
                app.logger.exception("Could not delete the previous profile photo.")

        changed_profile_fields = [
            field_name
            for field_name, old_value in original_profile_values.items()
            if old_value != {
                "Gender": user.gender,
                "Location": user.location,
                "About Me": user.bio,
                "Interests": user.interests,
                "Connection preference": user.connection_preference,
                "Contact-sharing preference": user.contact_sharing_enabled,
                "Profile photo": user.profile_photo
            }[field_name]
        ]

        if changed_profile_fields:
            try:
                send_admin_member_activity_notification(
                    user,
                    "Profile updated",
                    "Changed profile fields: "
                    + ", ".join(changed_profile_fields)
                )
            except Exception:
                app.logger.exception(
                    "Could not send profile update admin notification."
                )

        flash("Your profile has been updated.", "success")

        return redirect(url_for("profile"))

    return render_template("profile.html", user=user)


# --------------------------------------------------
# DISCOVER
# --------------------------------------------------

@app.route("/discover")
@login_required
@profile_complete_required
def discover():
    current_user = get_current_user()

    if current_user is None:
        session.clear()
        return redirect(url_for("login"))

    search = request.args.get("q", "").strip()
    gender_filter = request.args.get("gender", "").strip()
    preference_filter = request.args.get("preference", "").strip()
    location_filter = request.args.get("location", "").strip()

    allowed_genders = ["Male", "Female", "Other"]
    allowed_preferences = [
        "Dating",
        "Friendship",
        "Friends with benefits",
        "Casual connections",
        "Serious relationship"
    ]

    if gender_filter not in allowed_genders:
        gender_filter = ""

    if preference_filter not in allowed_preferences:
        preference_filter = ""

    try:
        min_age = int(request.args.get("min_age", "18"))
        max_age = int(request.args.get("max_age", "100"))
    except (TypeError, ValueError):
        min_age, max_age = 18, 100

    min_age = max(18, min(min_age, 100))
    max_age = max(18, min(max_age, 100))

    if min_age > max_age:
        min_age, max_age = 18, 100

    members = User.query.filter(
        User.id != current_user.id
    ).order_by(User.created_at.desc()).all()

    today = date.today()
    member_cards = []

    for member in members:
        if not member.date_of_birth:
            continue

        age = today.year - member.date_of_birth.year - (
            (today.month, today.day) <
            (member.date_of_birth.month, member.date_of_birth.day)
        )

        if age < 18 or age < min_age or age > max_age:
            continue

        if gender_filter and member.gender != gender_filter:
            continue

        if preference_filter and member.connection_preference != preference_filter:
            continue

        if location_filter and location_filter.casefold() not in (
            (member.location or "").casefold()
        ):
            continue

        searchable_text = " ".join([
            member.full_name or "",
            member.location or "",
            member.interests or "",
            member.bio or ""
        ]).casefold()

        if search and search.casefold() not in searchable_text:
            continue

        member_cards.append({
            "user": member,
            "age": age
        })

    return render_template(
        "discover.html",
        user=current_user,
        members=member_cards,
        search=search,
        gender_filter=gender_filter,
        preference_filter=preference_filter,
        location_filter=location_filter,
        min_age=min_age,
        max_age=max_age
    )


@app.route("/member/<int:user_id>")
@login_required
@profile_complete_required
def member_profile(user_id):
    current_user = get_current_user()

    if current_user is None:
        session.clear()
        return redirect(url_for("login"))

    member = db.session.get(User, user_id)

    if member is None:
        flash("That member could not be found.", "error")
        return redirect(url_for("discover"))

    if not member.date_of_birth:
        flash("This member's profile is unavailable.", "error")
        return redirect(url_for("discover"))

    today = date.today()
    age = today.year - member.date_of_birth.year - (
        (today.month, today.day) <
        (member.date_of_birth.month, member.date_of_birth.day)
    )

    if age < 18:
        flash("This profile is unavailable.", "error")
        return redirect(url_for("discover"))

    is_blocked_by_me = MemberBlock.query.filter_by(
        blocker_id=current_user.id,
        blocked_id=member.id
    ).first() is not None

    is_blocked_by_member = MemberBlock.query.filter_by(
        blocker_id=member.id,
        blocked_id=current_user.id
    ).first() is not None

    if is_blocked_by_member:
        flash("You cannot view this member's profile.", "error")
        return redirect(url_for("discover"))

    connection_request = ConnectionRequest.query.filter(
        db.or_(
            db.and_(
                ConnectionRequest.sender_id == current_user.id,
                ConnectionRequest.receiver_id == member.id
            ),
            db.and_(
                ConnectionRequest.sender_id == member.id,
                ConnectionRequest.receiver_id == current_user.id
            )
        )
    ).first()

    connection_status = "none"
    request_direction = None

    if connection_request:
        connection_status = connection_request.status

        if connection_request.sender_id == current_user.id:
            request_direction = "sent"
        else:
            request_direction = "received"

    now = datetime.utcnow()

    active_contact_unlock = ContactUnlock.query.filter(
        ContactUnlock.buyer_id == current_user.id,
        ContactUnlock.profile_owner_id == member.id,
        ContactUnlock.expires_at > now
    ).first()

    return render_template(
        "member_profile.html",
        user=current_user,
        member=member,
        age=age,
        is_blocked_by_me=is_blocked_by_me,
        is_blocked_by_member=is_blocked_by_member,
        connection_status=connection_status,
        request_direction=request_direction,
        subscriber_access=get_membership_status(current_user)["active"],
        contact_unlocked=active_contact_unlock is not None,
        contact_unlock_expires_at=(
            active_contact_unlock.expires_at.isoformat()
            if active_contact_unlock else None
        )
    )


# --------------------------------------------------


# --------------------------------------------------
# MEMBER BLOCKING AND REPORTING
# --------------------------------------------------

@app.route("/member/<int:user_id>/block", methods=["POST"])
@login_required
@profile_complete_required
def block_member(user_id):
    current_user = get_current_user()

    if user_id == current_user.id:
        flash("You cannot block yourself.", "error")
        return redirect(url_for("dashboard"))

    member = db.session.get(User, user_id)

    if member is None:
        flash("Member not found.", "error")
        return redirect(url_for("discover"))

    existing_block = MemberBlock.query.filter_by(
        blocker_id=current_user.id,
        blocked_id=user_id
    ).first()

    if existing_block:
        flash("You have already blocked this member.", "info")
    else:
        db.session.add(MemberBlock(
            blocker_id=current_user.id,
            blocked_id=user_id
        ))

        # Remove pending and accepted connections in either direction.
        # Rejected request history is preserved.
        ConnectionRequest.query.filter(
            or_(
                and_(
                    ConnectionRequest.sender_id == current_user.id,
                    ConnectionRequest.receiver_id == user_id
                ),
                and_(
                    ConnectionRequest.sender_id == user_id,
                    ConnectionRequest.receiver_id == current_user.id
                )
            ),
            ConnectionRequest.status.in_(["pending", "accepted"])
        ).delete(synchronize_session=False)

        db.session.commit()
        flash("Member blocked successfully.", "success")

    return redirect(url_for("member_profile", user_id=user_id))


@app.route("/member/<int:user_id>/unblock", methods=["POST"])
@login_required
@profile_complete_required
def unblock_member(user_id):
    current_user = get_current_user()

    block = MemberBlock.query.filter_by(
        blocker_id=current_user.id,
        blocked_id=user_id
    ).first()

    if block:
        db.session.delete(block)
        db.session.commit()
        flash("Member unblocked successfully.", "success")
    else:
        flash("This member is not on your block list.", "info")

    return redirect(url_for("member_profile", user_id=user_id))


@app.route("/member/<int:user_id>/report", methods=["POST"])
@login_required
@profile_complete_required
def report_member(user_id):
    current_user = get_current_user()

    if user_id == current_user.id:
        flash("You cannot report yourself.", "error")
        return redirect(url_for("dashboard"))

    member = db.session.get(User, user_id)

    if member is None:
        flash("Member not found.", "error")
        return redirect(url_for("discover"))

    reason = request.form.get("reason", "").strip()
    details = request.form.get("details", "").strip()

    allowed_reasons = {
        "Fake profile",
        "Harassment or bullying",
        "Inappropriate content",
        "Scam or fraud",
        "Threatening behaviour",
        "Other"
    }

    if reason not in allowed_reasons:
        flash("Please select a valid report reason.", "error")
        return redirect(url_for("member_profile", user_id=user_id))

    if len(details) > 1000:
        flash("Report details cannot exceed 1,000 characters.", "error")
        return redirect(url_for("member_profile", user_id=user_id))

    existing_report = MemberReport.query.filter_by(
        reporter_id=current_user.id,
        reported_user_id=user_id,
        status="pending"
    ).first()

    if existing_report:
        flash("You already have a pending report for this member.", "info")
    else:
        db.session.add(MemberReport(
            reporter_id=current_user.id,
            reported_user_id=user_id,
            reason=reason,
            details=details or None
        ))
        db.session.commit()
        flash("Your report has been submitted for review.", "success")

    return redirect(url_for("member_profile", user_id=user_id))


# CONNECTION REQUEST ROUTE
# --------------------------------------------------

@app.route("/connection/send/<int:receiver_id>", methods=["POST"])
@login_required
@profile_complete_required
def send_connection_request(receiver_id):
    current_user = get_current_user()

    if current_user is None:
        session.clear()
        return redirect(url_for("login"))

    if receiver_id == current_user.id:
        flash("You cannot send a connection request to yourself.", "error")
        return redirect(url_for("discover"))

    if members_have_blocked_each_other(current_user.id, receiver_id):
        flash("You cannot send a connection request to this member.", "error")
        return redirect(url_for("discover"))

    receiver = db.session.get(User, receiver_id)

    if receiver is None or not receiver.date_of_birth:
        flash("This member could not be found.", "error")
        return redirect(url_for("discover"))

    today = date.today()
    receiver_age = today.year - receiver.date_of_birth.year - (
        (today.month, today.day) <
        (receiver.date_of_birth.month, receiver.date_of_birth.day)
    )

    if receiver_age < 18:
        flash("You can only connect with adult members.", "error")
        return redirect(url_for("discover"))

    existing_request = ConnectionRequest.query.filter(
        db.or_(
            db.and_(
                ConnectionRequest.sender_id == current_user.id,
                ConnectionRequest.receiver_id == receiver_id
            ),
            db.and_(
                ConnectionRequest.sender_id == receiver_id,
                ConnectionRequest.receiver_id == current_user.id
            )
        )
    ).all()

    for request in existing_request:
        if request.status == "accepted":
            flash("You are already connected with this member.", "info")
            return redirect(url_for("member_profile", user_id=receiver_id))

        if (
            request.sender_id == current_user.id
            and request.status == "pending"
        ):
            flash("You have already sent this member a request.", "info")
            return redirect(url_for("member_profile", user_id=receiver_id))

        if (
            request.sender_id == receiver_id
            and request.status == "pending"
        ):
            flash("This member has already sent you a request. Check your requests.", "info")
            return redirect(url_for("member_profile", user_id=receiver_id))

    previous_request = ConnectionRequest.query.filter_by(
        sender_id=current_user.id,
        receiver_id=receiver_id
    ).first()

    if previous_request:
        previous_request.status = "pending"
        previous_request.created_at = datetime.utcnow()
        previous_request.responded_at = None
    else:
        new_request = ConnectionRequest(
            sender_id=current_user.id,
            receiver_id=receiver_id,
            status="pending"
        )
        db.session.add(new_request)

    db.session.commit()

    flash("Connection request sent successfully.", "success")
    return redirect(url_for("member_profile", user_id=receiver_id))


# --------------------------------------------------
# CONNECTION REQUESTS: INBOX, ACCEPT AND REJECT
# --------------------------------------------------

@app.route("/connections/requests")
@login_required
@profile_complete_required
def connection_requests():
    current_user = get_current_user()

    if current_user is None:
        session.clear()
        return redirect(url_for("login"))

    pending_requests = ConnectionRequest.query.filter_by(
        receiver_id=current_user.id,
        status="pending"
    ).order_by(
        ConnectionRequest.created_at.desc()
    ).all()

    request_items = []

    for connection_request in pending_requests:
        sender = db.session.get(User, connection_request.sender_id)

        if sender:
            request_items.append({
                "request": connection_request,
                "sender": sender
            })

    return render_template(
        "connection_requests.html",
        user=current_user,
        requests=request_items
    )


@app.route("/connection/accept/<int:request_id>", methods=["POST"])
@login_required
@profile_complete_required
def accept_connection_request(request_id):
    current_user = get_current_user()

    connection_request = db.session.get(
        ConnectionRequest,
        request_id
    )

    if (
        connection_request is None
        or connection_request.receiver_id != current_user.id
        or connection_request.status != "pending"
    ):
        flash("This connection request is unavailable.", "error")
        return redirect(url_for("connection_requests"))

    sender = db.session.get(User, connection_request.sender_id)

    if sender is None:
        flash("The member who sent this request could not be found.", "error")
        return redirect(url_for("connection_requests"))

    if members_have_blocked_each_other(current_user.id, sender.id):
        db.session.delete(connection_request)
        db.session.commit()
        flash("This connection request is no longer available.", "error")
        return redirect(url_for("connection_requests"))

    connection_request.status = "accepted"
    connection_request.responded_at = datetime.utcnow()

    notification = Notification(
        user_id=sender.id,
        actor_id=current_user.id,
        notification_type="connection_accepted",
        message=f"Your connection request to {current_user.full_name} has been accepted.",
        target_url=url_for("member_profile", user_id=current_user.id)
    )

    db.session.add(notification)
    db.session.commit()

    flash("Connection request accepted.", "success")
    return redirect(url_for("connection_requests"))


@app.route("/connection/reject/<int:request_id>", methods=["POST"])
@login_required
@profile_complete_required
def reject_connection_request(request_id):
    current_user = get_current_user()

    connection_request = db.session.get(
        ConnectionRequest,
        request_id
    )

    if (
        connection_request is None
        or connection_request.receiver_id != current_user.id
        or connection_request.status != "pending"
    ):
        flash("This connection request is unavailable.", "error")
        return redirect(url_for("connection_requests"))

    connection_request.status = "rejected"
    connection_request.responded_at = datetime.utcnow()

    db.session.commit()

    flash("Connection request rejected.", "info")
    return redirect(url_for("connection_requests"))


# --------------------------------------------------
# SUBSCRIPTION PAGE
# --------------------------------------------------

@app.route("/subscription")
@login_required
def subscription():
    flash("Nexa is currently free. No subscription or payment is required.", "success")
    return redirect(url_for("dashboard"))


# --------------------------------------------------
# START PAYSTACK SUBSCRIPTION PAYMENT
# --------------------------------------------------

@app.route("/payment/initialize/<plan_code>", methods=["POST"])
@login_required
def initialize_payment(plan_code):
    flash("Nexa is currently free. No payment is required.", "info")
    return redirect(url_for("dashboard"))


# --------------------------------------------------
# INITIALIZE CONTACT UNLOCK PAYMENT
# --------------------------------------------------

@app.route("/contact/unlock/<int:profile_owner_id>", methods=["POST"])
@login_required
def initialize_contact_unlock(profile_owner_id):
    buyer = get_current_user()
    owner = db.session.get(User, profile_owner_id)

    if buyer is None:
        session.clear()
        return redirect(url_for("login"))

    if owner is None or owner.id == buyer.id:
        flash("Invalid member profile.", "error")
        return redirect(url_for("discover"))

    if members_blocked_either_way(buyer.id, owner.id):
        flash("Contact unlocking is unavailable because this member relationship is blocked.", "error")
        return redirect(url_for("discover"))

    if not owner.contact_sharing_enabled or not owner.phone:
        flash("This member is not currently sharing their phone number.", "error")
        return redirect(url_for("member_profile", user_id=owner.id))

    if get_membership_status(buyer)["active"]:
        flash(
            "Free Nexa membership includes access to shared phone numbers when a member enables contact sharing.",
            "info"
        )
        return redirect(url_for("member_profile", user_id=owner.id))

    existing = ContactUnlock.query.filter_by(
        buyer_id=buyer.id,
        profile_owner_id=owner.id
    ).first()

    now = datetime.utcnow()

    if existing and existing.expires_at and existing.expires_at > now:
        flash("Your contact access is still active.", "info")
        return redirect(url_for("member_profile", user_id=owner.id))

    if not PAYSTACK_SECRET_KEY or PAYSTACK_MODE != "test":
        flash("Contact unlocking is currently available in test mode only.", "error")
        return redirect(url_for("member_profile", user_id=owner.id))

    reference = "NEXA-" + uuid.uuid4().hex

    payment = Payment(
        user_id=buyer.id,
        target_user_id=owner.id,
        reference=reference,
        purpose="contact_unlock",
        amount_kobo=CONTACT_UNLOCK_AMOUNT_KOBO,
        currency="NGN",
        status="pending"
    )

    db.session.add(payment)
    db.session.commit()

    callback_url = os.environ.get(
        "PAYSTACK_CALLBACK_URL",
        url_for("payment_callback", _external=True)
    )

    payload = {
        "email": buyer.email,
        "amount": CONTACT_UNLOCK_AMOUNT_KOBO,
        "currency": "NGN",
        "reference": reference,
        "callback_url": callback_url,
        "metadata": {
            "user_id": buyer.id,
            "target_user_id": owner.id,
            "purpose": "contact_unlock"
        }
    }

    try:
        response = requests.post(
            f"{PAYSTACK_BASE_URL}/transaction/initialize",
            json=payload,
            headers={
                "Authorization": f"Bearer {PAYSTACK_SECRET_KEY}",
                "Content-Type": "application/json"
            },
            timeout=30
        )
        response.raise_for_status()
        result = response.json()

        if not result.get("status"):
            payment.status = "failed"
            db.session.commit()
            flash("Paystack could not initialize this payment.", "error")
            return redirect(url_for("member_profile", user_id=owner.id))

        return redirect(result["data"]["authorization_url"])

    except requests.RequestException:
        payment.status = "failed"
        db.session.commit()
        app.logger.exception("Contact unlock payment initialization failed.")
        flash("Unable to connect to Paystack. Please try again.", "error")
        return redirect(url_for("member_profile", user_id=owner.id))


# --------------------------------------------------
# PAYSTACK CALLBACK
# --------------------------------------------------

@app.route("/payment/callback")
def payment_callback():
    reference = request.args.get("reference", "").strip()

    if not reference:
        flash("No payment reference was received.", "error")
        return redirect(url_for("subscription"))

    payment = Payment.query.filter_by(
        reference=reference
    ).first()

    if payment is None:
        flash("Payment record was not found.", "error")
        return redirect(url_for("subscription"))

    try:
        verified_payment = verify_and_complete_payment(reference)

        if verified_payment.purpose == "contact_unlock":
            active_unlock = ContactUnlock.query.filter(
                ContactUnlock.buyer_id == verified_payment.user_id,
                ContactUnlock.profile_owner_id == verified_payment.target_user_id,
                ContactUnlock.expires_at > datetime.utcnow()
            ).first()

            if active_unlock:
                flash("Payment confirmed. The phone number is now unlocked.", "success")
                return redirect(url_for(
                    "member_profile",
                    user_id=verified_payment.target_user_id
                ))

            flash(
                "Your payment was confirmed, but contact access was not granted. Please contact support regarding this payment.",
                "error"
            )
            return redirect(url_for("discover"))

        if verified_payment.status == "success":
            flash(
                "Payment confirmed. Your Nexa subscription is active.",
                "success"
            )

        return redirect(url_for("subscription"))

    except (requests.RequestException, ValueError):
        db.session.rollback()

        app.logger.exception("Paystack verification failed.")

        flash(
            "We could not confirm your payment yet. Please contact support if you were charged.",
            "error"
        )

        return redirect(url_for("subscription"))


# --------------------------------------------------
# PAYSTACK WEBHOOK
# --------------------------------------------------

@app.route("/payment/webhook", methods=["POST"])
@csrf.exempt
def paystack_webhook():
    if not PAYSTACK_SECRET_KEY:
        abort(503)

    signature = request.headers.get(
        "x-paystack-signature", ""
    )

    raw_body = request.get_data()

    expected_signature = hmac.new(
        PAYSTACK_SECRET_KEY.encode("utf-8"),
        raw_body,
        hashlib.sha512
    ).hexdigest()

    if not hmac.compare_digest(
        signature,
        expected_signature
    ):
        abort(401)

    event = request.get_json(silent=True) or {}

    if event.get("event") == "charge.success":
        reference = (
            event.get("data", {}).get("reference", "")
        )

        if reference:
            try:
                verify_and_complete_payment(reference)

            except (requests.RequestException, ValueError):
                db.session.rollback()
                app.logger.exception(
                    "Paystack webhook payment verification failed."
                )
                return "Verification failed", 500

    return "OK", 200


# --------------------------------------------------
# SETTINGS
# --------------------------------------------------

@app.route("/settings", methods=["GET", "POST"])
@login_required
def settings():
    user = get_current_user()

    if user is None:
        session.clear()
        return redirect(url_for("login"))

    if request.method == "POST":
        action = request.form.get("action", "")

        if action == "update_account":
            full_name = request.form.get("full_name", "").strip()
            email = request.form.get("email", "").strip().lower()
            phone = request.form.get("phone", "").strip()

            if not full_name or not email or not phone:
                flash("Please complete all account fields.", "error")
                return redirect(url_for("settings"))

            existing_user = User.query.filter(
                User.email == email,
                User.id != user.id
            ).first()

            if existing_user:
                flash("That email address is already registered.", "error")
                return redirect(url_for("settings"))

            changed_account_fields = []

            if user.full_name != full_name:
                changed_account_fields.append("Full name")

            if user.email != email:
                changed_account_fields.append("Email address")

            if user.phone != phone:
                changed_account_fields.append("Phone number")

            user.full_name = full_name
            user.email = email
            user.phone = phone

            db.session.commit()

            if changed_account_fields:
                try:
                    send_admin_member_activity_notification(
                        user,
                        "Account information updated",
                        "Changed account fields: "
                        + ", ".join(changed_account_fields)
                    )
                except Exception:
                    app.logger.exception(
                        "Could not send account update admin notification."
                    )

            flash("Your account information has been updated.", "success")

        elif action == "change_password":
            current_password = request.form.get("current_password", "")
            new_password = request.form.get("new_password", "")
            confirm_password = request.form.get("confirm_password", "")

            if not user.check_password(current_password):
                flash("Your current password is incorrect.", "error")
                return redirect(url_for("settings"))

            if len(new_password) < 8:
                flash("Your new password must contain at least 8 characters.", "error")
                return redirect(url_for("settings"))

            if new_password != confirm_password:
                flash("The new passwords do not match.", "error")
                return redirect(url_for("settings"))

            user.set_password(new_password)
            db.session.commit()

            try:
                send_admin_member_activity_notification(
                    user,
                    "Password changed",
                    "The member successfully changed their password."
                )
            except Exception:
                app.logger.exception(
                    "Could not send password change admin notification."
                )

            flash("Your password has been changed successfully.", "success")

        else:
            flash("Invalid settings request.", "error")

        return redirect(url_for("settings"))

    current_subscription = Subscription.query.filter_by(
        user_id=user.id
    ).first()

    return render_template(
        "settings.html",
        user=user,
        current_subscription=current_subscription
    )


# --------------------------------------------------
# LOGOUT
# --------------------------------------------------

@app.route("/logout")
@login_required
def logout():
    session.clear()

    flash(
        "You have signed out successfully.",
        "success"
    )

    return redirect(url_for("login"))


# --------------------------------------------------
# DATABASE CREATION AND SAFE MIGRATIONS
# --------------------------------------------------

with app.app_context():

    db.create_all()

    with db.engine.begin() as connection:

        columns = {
            column["name"]
            for column in sqlalchemy_inspect(connection).get_columns("user")
        }

        migrations = {
            "is_admin": (
                "ALTER TABLE \"user\" "
                "ADD COLUMN is_admin BOOLEAN NOT NULL DEFAULT FALSE"
            ),

            "is_approved": (
                "ALTER TABLE \"user\" "
                "ADD COLUMN is_approved BOOLEAN NOT NULL DEFAULT TRUE"
            ),

            "is_suspended": (
                "ALTER TABLE \"user\" "
                "ADD COLUMN is_suspended BOOLEAN NOT NULL DEFAULT FALSE"
            ),

            "suspension_reason": (
                "ALTER TABLE \"user\" "
                "ADD COLUMN suspension_reason VARCHAR(500)"
            ),

            "suspended_at": (
                "ALTER TABLE \"user\" "
                "ADD COLUMN suspended_at TIMESTAMP"
            ),

            "application_rejected": (
                "ALTER TABLE \"user\" "
                "ADD COLUMN application_rejected BOOLEAN NOT NULL DEFAULT FALSE"
            ),

            "application_rejection_reason": (
                "ALTER TABLE \"user\" "
                "ADD COLUMN application_rejection_reason VARCHAR(500)"
            ),

            "application_rejected_at": (
                "ALTER TABLE \"user\" "
                "ADD COLUMN application_rejected_at TIMESTAMP"
            ),

            "password_reset_token_hash": (
                "ALTER TABLE \"user\" "
                "ADD COLUMN password_reset_token_hash VARCHAR(64)"
            ),

            "must_change_password": (
                'ALTER TABLE "user" '
                "ADD COLUMN must_change_password BOOLEAN NOT NULL DEFAULT FALSE"
            ),

            "temporary_password_expires_at": (
                'ALTER TABLE "user" '
                "ADD COLUMN temporary_password_expires_at TIMESTAMP"
            ),

            "email_verified": (
                "ALTER TABLE \"user\" "
                "ADD COLUMN email_verified BOOLEAN NOT NULL DEFAULT FALSE"
            ),

            "email_verified_at": (
                "ALTER TABLE \"user\" "
                "ADD COLUMN email_verified_at TIMESTAMP"
            ),

            "email_verification_code_hash": (
                "ALTER TABLE \"user\" "
                "ADD COLUMN email_verification_code_hash VARCHAR(64)"
            ),

            "email_verification_expires_at": (
                "ALTER TABLE \"user\" "
                "ADD COLUMN email_verification_expires_at TIMESTAMP"
            ),

            "email_verification_attempts": (
                "ALTER TABLE \"user\" "
                "ADD COLUMN email_verification_attempts "
                "INTEGER NOT NULL DEFAULT 0"
            ),

            "gender": (
                "ALTER TABLE \"user\" "
                "ADD COLUMN gender VARCHAR(30) DEFAULT ''"
            ),

            "location": (
                "ALTER TABLE \"user\" "
                "ADD COLUMN location VARCHAR(150) DEFAULT ''"
            ),

            "bio": (
                "ALTER TABLE \"user\" "
                "ADD COLUMN bio TEXT DEFAULT ''"
            ),

            "interests": (
                "ALTER TABLE \"user\" "
                "ADD COLUMN interests VARCHAR(500) DEFAULT ''"
            ),

            "connection_preference": (
                "ALTER TABLE \"user\" "
                "ADD COLUMN connection_preference VARCHAR(50) DEFAULT ''"
            ),

            "profile_photo": (
                "ALTER TABLE \"user\" "
                "ADD COLUMN profile_photo VARCHAR(255) DEFAULT ''"
            )
        }

        for column, sql in migrations.items():

            if column not in columns:
                connection.execute(text(sql))

        # Safely add media_type to an existing Status table.
        status_columns = {
            column["name"]
            for column in sqlalchemy_inspect(connection).get_columns("status")
        }

        if "media_type" not in status_columns:
            connection.execute(
                text(
                    "ALTER TABLE status "
                    "ADD COLUMN media_type VARCHAR(10) "
                    "NOT NULL DEFAULT 'image'"
                )
            )

        if "text_content" not in status_columns:
            connection.execute(
                text("ALTER TABLE status ADD COLUMN text_content TEXT")
            )

        if "caption" not in status_columns:
            connection.execute(
                text("ALTER TABLE status ADD COLUMN caption TEXT")
            )

        if "background_color" not in status_columns:
            connection.execute(
                text(
                    "ALTER TABLE status ADD COLUMN background_color "
                    "VARCHAR(20) NOT NULL DEFAULT '#5631A8'"
                )
            )


# --------------------------------------------------
# RUN APPLICATION
# --------------------------------------------------

if __name__ == "__main__":
    app.run(debug=True)
