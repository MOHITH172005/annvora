
import os
import json
import re
import hashlib
import secrets
import hmac

from flask import Flask, request, jsonify
from flask_cors import CORS

import firebase_admin
from firebase_admin import credentials, db


# --------------------------------------------------
# FLASK APP + CORS
# --------------------------------------------------

app = Flask(__name__)

CORS(
    app,
    resources={
        r"/api/*": {
            "origins": "*",
            "methods": ["GET", "POST", "OPTIONS"],
            "allow_headers": ["Content-Type", "Authorization"]
        }
    }
)


# --------------------------------------------------
# AANVORA CONFIGURATION
# --------------------------------------------------

APP_NAME = "AANVORA"

FIREBASE_DATABASE_URL = (
    "https://tripmate-74df9-default-rtdb."
    "asia-southeast1.firebasedatabase.app"
)

AANVORA_USERS_NODE = "annvora_signup"
AANVORA_SELLERS_NODE = "annvora_seller"

PBKDF2_ITERATIONS = 310000


# --------------------------------------------------
# FIREBASE INITIALIZATION
# --------------------------------------------------

def initialize_firebase():

    try:
        firebase_admin.get_app("annvora_backend")
        return

    except ValueError:
        pass

    service_account_json = os.environ.get(
        "FIREBASE_SERVICE_ACCOUNT"
    )

    if not service_account_json:
        raise RuntimeError(
            "AANVORA Firebase credentials not configured"
        )

    service_account_info = json.loads(
        service_account_json
    )

    credential = credentials.Certificate(
        service_account_info
    )

    firebase_admin.initialize_app(
        credential,
        {"databaseURL": FIREBASE_DATABASE_URL},
        name="annvora_backend"
    )


def firebase_app():

    initialize_firebase()

    return firebase_admin.get_app("annvora_backend")


def aanvora_users_ref():

    return db.reference(
        AANVORA_USERS_NODE,
        app=firebase_app()
    )


def aanvora_sellers_ref():

    return db.reference(
        AANVORA_SELLERS_NODE,
        app=firebase_app()
    )


def find_account(mobile):

    user = aanvora_users_ref().child(mobile).get()
    seller = aanvora_sellers_ref().child(mobile).get()

    # If duplicate records exist, do not guess which account to use.
    if isinstance(user, dict) and isinstance(seller, dict):
        return None, None, "duplicate"

    if isinstance(user, dict):
        return user, aanvora_users_ref().child(mobile), "user"

    if isinstance(seller, dict):
        return seller, aanvora_sellers_ref().child(mobile), "seller"

    return None, None, None


# --------------------------------------------------
# PASSWORD SECURITY
# --------------------------------------------------

def hash_password(password, salt):

    return hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt.encode("utf-8"),
        PBKDF2_ITERATIONS
    ).hex()


# --------------------------------------------------
# HELPERS
# --------------------------------------------------

def get_request_data():

    data = request.get_json(silent=True)

    if not isinstance(data, dict):
        return None

    return data


def normalize_mobile(value):

    mobile = re.sub(r"\D", "", str(value or ""))

    if not 10 <= len(mobile) <= 15:
        return None

    return mobile


def error_response(message, status):

    return jsonify({
        "success": False,
        "app": APP_NAME,
        "message": message
    }), status


# --------------------------------------------------
# HOME
# --------------------------------------------------

@app.route("/", methods=["GET"])
def home():

    return jsonify({
        "success": True,
        "app": APP_NAME,
        "message": "AANVORA Backend is running"
    }), 200


# --------------------------------------------------
# HEALTH CHECK
# --------------------------------------------------

@app.route("/api/health", methods=["GET"])
def health():

    try:

        initialize_firebase()

        return jsonify({
            "success": True,
            "app": APP_NAME,
            "message": "AANVORA Firebase connection initialized",
            "database": "TRIPRIDE Firebase project",
            "nodes": [
                AANVORA_USERS_NODE,
                AANVORA_SELLERS_NODE
            ]
        }), 200

    except Exception:

        app.logger.exception("AANVORA health check failed")

        return error_response(
            "AANVORA Firebase connection failed",
            500
        )


# --------------------------------------------------
# API TEST
# --------------------------------------------------

@app.route("/api/test", methods=["GET"])
def test():

    return jsonify({
        "success": True,
        "app": APP_NAME,
        "message": "AANVORA API working"
    }), 200


# --------------------------------------------------
# CHECK EXISTING ACCOUNT
# --------------------------------------------------

@app.route("/api/check-user", methods=["POST"])
def check_user():

    try:

        data = get_request_data()

        if data is None:
            return error_response("Invalid request", 400)

        mobile = normalize_mobile(data.get("mobile"))

        if not mobile:
            return error_response("Invalid mobile number", 400)

        user, _, account_type = find_account(mobile)

        if account_type == "duplicate":
            return error_response(
                "Account records need support verification",
                409
            )

        return jsonify({
            "success": True,
            "app": APP_NAME,
            "exists": user is not None,
            "accountType": account_type
        }), 200

    except Exception:

        app.logger.exception("AANVORA account check failed")

        return error_response(
            "Unable to check AANVORA account",
            500
        )


# --------------------------------------------------
# SIGNUP - USER OR SELLER
# --------------------------------------------------

@app.route("/api/signup", methods=["POST"])
def signup():

    try:

        data = get_request_data()

        if data is None:
            return error_response("Invalid request", 400)

        mobile = normalize_mobile(data.get("mobile"))

        name = str(data.get("name") or "").strip()
        city = str(data.get("city") or "").strip()
        password = data.get("password")

        account_type = str(
            data.get("accountType") or "user"
        ).strip().lower()

        if not mobile:
            return error_response("Invalid mobile number", 400)

        if not name or len(name) > 100:
            return error_response("Enter a valid full name", 400)

        if len(city) > 100:
            return error_response("City name is too long", 400)

        if (
            not isinstance(password, str)
            or len(password) < 8
            or len(password) > 128
        ):
            return error_response(
                "Password must contain 8 to 128 characters",
                400
            )

        if account_type not in ("user", "seller"):
            return error_response(
                "Invalid account type",
                400
            )

        # Check BOTH nodes to prevent duplicate mobile accounts.
        existing_user = (
            aanvora_users_ref().child(mobile).get()
        )

        existing_seller = (
            aanvora_sellers_ref().child(mobile).get()
        )

        if existing_user is not None or existing_seller is not None:
            return error_response(
                "Mobile number already registered in AANVORA",
                409
            )

        salt = secrets.token_hex(16)

        password_hash = hash_password(password, salt)

        # Select the correct Firebase node.
        if account_type == "seller":
            account_ref = aanvora_sellers_ref().child(mobile)
        else:
            account_ref = aanvora_users_ref().child(mobile)

        account_ref.set({

            "app": APP_NAME,
            "accountType": account_type,
            "name": name,
            "mobile": mobile,
            "city": city,
            "passwordSalt": salt,
            "passwordHash": password_hash,
            "createdAt": {".sv": "timestamp"}

        })

        return jsonify({

            "success": True,
            "app": APP_NAME,
            "message": (
                "AANVORA seller account created successfully"
                if account_type == "seller"
                else "AANVORA account created successfully"
            ),
            "accountType": account_type

        }), 201

    except Exception:

        app.logger.exception("AANVORA signup failed")

        return error_response(
            "AANVORA signup failed. Please try again.",
            500
        )


# --------------------------------------------------
# LOGIN - USER OR SELLER
# --------------------------------------------------

@app.route("/api/login", methods=["POST"])
def login():

    try:

        data = get_request_data()

        if data is None:
            return error_response("Invalid request", 400)

        mobile = normalize_mobile(data.get("mobile"))
        password = data.get("password")

        if (
            not mobile
            or not isinstance(password, str)
            or len(password) > 128
        ):
            return error_response(
                "Invalid mobile number or password",
                401
            )

        user, _, account_type = find_account(mobile)

        if account_type == "duplicate":
            return error_response(
                "Account records need support verification",
                409
            )

        if not isinstance(user, dict):
            return error_response(
                "Invalid mobile number or password",
                401
            )

        salt = user.get("passwordSalt")
        stored_hash = user.get("passwordHash")

        if (
            not isinstance(salt, str)
            or not isinstance(stored_hash, str)
        ):
            return error_response(
                "Invalid mobile number or password",
                401
            )

        entered_hash = hash_password(password, salt)

        if not hmac.compare_digest(entered_hash, stored_hash):
            return error_response(
                "Invalid mobile number or password",
                401
            )

        # Older accounts in annvora_signup are treated as users.
        account_type = (
            user.get("accountType") or account_type or "user"
        )

        return jsonify({

            "success": True,
            "app": APP_NAME,
            "message": "AANVORA login successful",

            "user": {
                "name": user.get("name", ""),
                "mobile": user.get("mobile", mobile),
                "city": user.get("city", ""),
                "accountType": account_type
            }

        }), 200

    except Exception:

        app.logger.exception("AANVORA login failed")

        return error_response(
            "AANVORA login failed. Please try again.",
            500
        )


# --------------------------------------------------
# FORGOT PASSWORD / RESET PASSWORD
# --------------------------------------------------

@app.route("/api/reset-password", methods=["POST"])
def reset_password():

    try:

        data = get_request_data()

        if data is None:
            return error_response("Invalid request", 400)

        mobile = normalize_mobile(data.get("mobile"))
        otp = data.get("otp")
        password = data.get("password")

        if not mobile:
            return error_response("Invalid mobile number", 400)

        if (
            not isinstance(otp, str)
            or not re.fullmatch(r"\d{6}", otp)
        ):
            return error_response(
                "Enter a valid 6-digit OTP",
                400
            )

        if (
            not isinstance(password, str)
            or len(password) < 8
            or len(password) > 128
        ):
            return error_response(
                "Password must contain 8 to 128 characters",
                400
            )

        # Temporary testing OTP only.
        expected_otp = os.environ.get("AANVORA_TEST_OTP")

        if not expected_otp:
            return error_response(
                "Password reset OTP service is not configured",
                503
            )

        if not hmac.compare_digest(otp, expected_otp):
            return error_response("Invalid OTP", 400)

        user, account_ref, account_type = find_account(mobile)

        if account_type == "duplicate":
            return error_response(
                "Account records need support verification",
                409
            )

        if not isinstance(user, dict) or account_ref is None:
            return error_response(
                "AANVORA account not found",
                404
            )

        new_salt = secrets.token_hex(16)

        new_password_hash = hash_password(
            password,
            new_salt
        )

        account_ref.update({

            "passwordSalt": new_salt,
            "passwordHash": new_password_hash,
            "updatedAt": {".sv": "timestamp"}

        })

        return jsonify({

            "success": True,
            "app": APP_NAME,
            "message": "AANVORA password reset successfully",
            "accountType": account_type

        }), 200

    except Exception:

        app.logger.exception("AANVORA password reset failed")

        return error_response(
            "Password reset failed. Please try again.",
            500
        )


# --------------------------------------------------
# LOCAL DEVELOPMENT
# --------------------------------------------------

if __name__ == "__main__":

    app.run(
        host="0.0.0.0",
        port=5000,
        debug=False
    )
