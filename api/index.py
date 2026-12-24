import os
import json
import re
import hashlib
import secrets
import hmac
from urllib.parse import urlparse

from flask import Flask, request, jsonify
from flask_cors import CORS

import firebase_admin
from firebase_admin import credentials, db


# --------------------------------------------------
# FLASK APP + CORS
# --------------------------------------------------

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 2 * 1024 * 1024  # 2 MB JSON request limit

CORS(
    app,
    resources={
        r"/api/*": {
            "origins": "*",
            "methods": ["GET", "POST", "OPTIONS"],
            "allow_headers": ["Content-Type", "Authorization"],
        }
    },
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
MAX_CROPS_PER_SELLER = 50


# --------------------------------------------------
# FIREBASE INITIALIZATION
# --------------------------------------------------

def initialize_firebase():
    try:
        firebase_admin.get_app("annvora_backend")
        return
    except ValueError:
        pass

    service_account_json = os.environ.get("FIREBASE_SERVICE_ACCOUNT")

    if not service_account_json:
        raise RuntimeError(
            "AANVORA Firebase credentials not configured"
        )

    service_account_info = json.loads(service_account_json)
    credential = credentials.Certificate(service_account_info)

    firebase_admin.initialize_app(
        credential,
        {"databaseURL": FIREBASE_DATABASE_URL},
        name="annvora_backend",
    )


def firebase_app():
    initialize_firebase()
    return firebase_admin.get_app("annvora_backend")


def aanvora_users_ref():
    return db.reference(
        AANVORA_USERS_NODE,
        app=firebase_app(),
    )


def aanvora_sellers_ref():
    return db.reference(
        AANVORA_SELLERS_NODE,
        app=firebase_app(),
    )


def find_account(mobile):
    user_ref = aanvora_users_ref().child(mobile)
    seller_ref = aanvora_sellers_ref().child(mobile)

    user = user_ref.get()
    seller = seller_ref.get()

    # Do not guess if the same mobile exists in both nodes.
    if isinstance(user, dict) and isinstance(seller, dict):
        return None, None, "duplicate"

    if isinstance(user, dict):
        return user, user_ref, "user"

    if isinstance(seller, dict):
        return seller, seller_ref, "seller"

    return None, None, None


# --------------------------------------------------
# PASSWORD SECURITY
# --------------------------------------------------

def hash_password(password, salt):
    return hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt.encode("utf-8"),
        PBKDF2_ITERATIONS,
    ).hex()


def verify_password(account, password):
    salt = account.get("passwordSalt")
    stored_hash = account.get("passwordHash")

    if not isinstance(salt, str) or not isinstance(stored_hash, str):
        return False

    entered_hash = hash_password(password, salt)
    return hmac.compare_digest(entered_hash, stored_hash)


# --------------------------------------------------
# COMMON HELPERS
# --------------------------------------------------

def get_request_data():
    data = request.get_json(silent=True)
    return data if isinstance(data, dict) else None


def normalize_mobile(value):
    mobile = re.sub(r"\D", "", str(value or ""))
    if not 10 <= len(mobile) <= 15:
        return None
    return mobile


def clean_text(value, max_length=500):
    if not isinstance(value, str):
        return ""
    return value.strip()[:max_length]


def valid_https_url(value):
    if value in (None, ""):
        return True

    if not isinstance(value, str) or len(value) > 2048:
        return False

    parsed = urlparse(value)
    return parsed.scheme == "https" and bool(parsed.netloc)


def error_response(message, status):
    return jsonify({
        "success": False,
        "app": APP_NAME,
        "message": message,
    }), status


def valid_positive_number(value):
    try:
        number = float(value)
        if number <= 0 or number > 100000000:
            return None
        return number
    except (TypeError, ValueError):
        return None


# --------------------------------------------------
# HOME
# --------------------------------------------------

@app.route("/", methods=["GET"])
def home():
    return jsonify({
        "success": True,
        "app": APP_NAME,
        "message": "AANVORA Backend is running",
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
                AANVORA_SELLERS_NODE,
            ],
        }), 200

    except Exception:
        app.logger.exception("AANVORA health check failed")
        return error_response(
            "AANVORA Firebase connection failed",
            500,
        )


# --------------------------------------------------
# API TEST
# --------------------------------------------------

@app.route("/api/test", methods=["GET"])
def test():
    return jsonify({
        "success": True,
        "app": APP_NAME,
        "message": "AANVORA API working",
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

        account, _, account_type = find_account(mobile)

        if account_type == "duplicate":
            return error_response(
                "Account records need support verification",
                409,
            )

        return jsonify({
            "success": True,
            "app": APP_NAME,
            "exists": account is not None,
            "accountType": account_type,
        }), 200

    except Exception:
        app.logger.exception("AANVORA account check failed")
        return error_response(
            "Unable to check AANVORA account",
            500,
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
        name = clean_text(data.get("name"), 100)
        city = clean_text(data.get("city"), 100)
        password = data.get("password")

        account_type = str(
            data.get("accountType") or "user"
        ).strip().lower()

        if not mobile:
            return error_response("Invalid mobile number", 400)

        if not name:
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
                400,
            )

        if account_type not in ("user", "seller"):
            return error_response("Invalid account type", 400)

        # Check both nodes to prevent duplicate mobile accounts.
        existing_user = aanvora_users_ref().child(mobile).get()
        existing_seller = aanvora_sellers_ref().child(mobile).get()

        if existing_user is not None or existing_seller is not None:
            return error_response(
                "Mobile number already registered in AANVORA",
                409,
            )

        salt = secrets.token_hex(16)
        password_hash = hash_password(password, salt)

        account_ref = (
            aanvora_sellers_ref().child(mobile)
            if account_type == "seller"
            else aanvora_users_ref().child(mobile)
        )

        account_ref.set({
            "app": APP_NAME,
            "accountType": account_type,
            "name": name,
            "mobile": mobile,
            "city": city,
            "passwordSalt": salt,
            "passwordHash": password_hash,
            "createdAt": {".sv": "timestamp"},
        })

        return jsonify({
            "success": True,
            "app": APP_NAME,
            "message": (
                "AANVORA seller account created successfully"
                if account_type == "seller"
                else "AANVORA account created successfully"
            ),
            "accountType": account_type,
        }), 201

    except Exception:
        app.logger.exception("AANVORA signup failed")
        return error_response(
            "AANVORA signup failed. Please try again.",
            500,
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
                401,
            )

        account, _, account_type = find_account(mobile)

        if account_type == "duplicate":
            return error_response(
                "Account records need support verification",
                409,
            )

        if not isinstance(account, dict):
            return error_response(
                "Invalid mobile number or password",
                401,
            )

        if not verify_password(account, password):
            return error_response(
                "Invalid mobile number or password",
                401,
            )

        account_type = (
            account.get("accountType") or account_type or "user"
        )

        return jsonify({
            "success": True,
            "app": APP_NAME,
            "message": "AANVORA login successful",
            "user": {
                "name": account.get("name", ""),
                "mobile": account.get("mobile", mobile),
                "city": account.get("city", ""),
                "accountType": account_type,
                "profileStatus": account.get("profileStatus", "incomplete"),
            },
        }), 200

    except Exception:
        app.logger.exception("AANVORA login failed")
        return error_response(
            "AANVORA login failed. Please try again.",
            500,
        )


# --------------------------------------------------
# SELLER PROFILE - SAVE / UPDATE
# --------------------------------------------------

@app.route("/api/seller/profile", methods=["POST"])
def save_seller_profile():
    try:
        data = get_request_data()
        if data is None:
            return error_response("Invalid request", 400)

        # Verify seller account using existing mobile + password.
        mobile = normalize_mobile(data.get("mobile"))
        password = data.get("password")

        if (
            not mobile
            or not isinstance(password, str)
            or len(password) > 128
        ):
            return error_response("Invalid login details", 401)

        seller_ref = aanvora_sellers_ref().child(mobile)
        seller = seller_ref.get()

        if not isinstance(seller, dict):
            return error_response(
                "Seller account not found. Please register first.",
                404,
            )

        if not verify_password(seller, password):
            return error_response("Invalid login details", 401)

        # FARM DETAILS
        farm_name = clean_text(data.get("farmName"), 100)
        farm_location = clean_text(data.get("farmLocation"), 250)
        farm_size = clean_text(data.get("farmSize"), 50)
        ownership = clean_text(data.get("ownership"), 80)
        farming_type = clean_text(data.get("farmingType"), 100)

        if not farm_location:
            return error_response("Farm location is required", 400)

        if not ownership or not farming_type:
            return error_response(
                "Select farm ownership and farming type",
                400,
            )

        # CROP DETAILS
        crops = data.get("crops")

        if not isinstance(crops, list) or not crops:
            return error_response("Add at least one crop", 400)

        if len(crops) > MAX_CROPS_PER_SELLER:
            return error_response(
                f"Maximum {MAX_CROPS_PER_SELLER} crops are allowed",
                400,
            )

        clean_crops = []

        for index, crop in enumerate(crops):
            if not isinstance(crop, dict):
                return error_response(
                    f"Invalid crop details at item {index + 1}",
                    400,
                )

            crop_name = clean_text(crop.get("cropName"), 100)
            category = clean_text(crop.get("category"), 100)
            variety = clean_text(crop.get("variety"), 100)
            banana_type = clean_text(crop.get("bananaType"), 50)

            quantity = valid_positive_number(crop.get("quantity"))
            price_per_kg = valid_positive_number(crop.get("pricePerKg"))

            if not crop_name or not category:
                return error_response(
                    f"Crop name and category are required for item {index + 1}",
                    400,
                )

            if quantity is None or price_per_kg is None:
                return error_response(
                    f"Enter a valid quantity and price per KG for {crop_name}",
                    400,
                )

            photo_url = crop.get("photoUrl", "")
            video_url = crop.get("videoUrl", "")

            if (
                not valid_https_url(photo_url)
                or not valid_https_url(video_url)
            ):
                return error_response(
                    f"Invalid photo or video URL for {crop_name}",
                    400,
                )

            clean_crops.append({
                "cropName": crop_name,
                "category": category,
                "variety": variety,
                "bananaType": banana_type,
                "quantity": quantity,
                "pricePerKg": price_per_kg,
                "photoUrl": photo_url or "",
                "videoUrl": video_url or "",
            })

        # AGENCY PICKUP DETAILS
        pickup = data.get("pickup")

        if not isinstance(pickup, dict):
            return error_response(
                "Pickup details are required",
                400,
            )

        pickup_name = clean_text(pickup.get("contactName"), 100)
        pickup_mobile = normalize_mobile(pickup.get("mobile"))
        pickup_address = clean_text(pickup.get("address"), 500)
        pickup_pincode = re.sub(
            r"\D",
            "",
            str(pickup.get("pincode") or ""),
        )

        if (
            not pickup_name
            or not pickup_mobile
            or not pickup_address
            or not re.fullmatch(r"\d{6}", pickup_pincode)
        ):
            return error_response(
                "Enter valid pickup contact and complete address",
                400,
            )

        # ONE CHECKBOX FOR ALL POLICIES
        if data.get("policyAccepted") is not True:
            return error_response(
                "Please accept all AANVORA seller policies",
                400,
            )

        # Store profile under sellerProfile so signup/password fields remain.
        profile = {
            "farm": {
                "farmName": farm_name,
                "farmLocation": farm_location,
                "farmSize": farm_size,
                "ownership": ownership,
                "farmingType": farming_type,
            },
            "crops": clean_crops,
            "pickup": {
                "contactName": pickup_name,
                "mobile": pickup_mobile,
                "address": pickup_address,
                "pincode": pickup_pincode,
            },
            "packingAgreement": {
                "policyAccepted": True,
                "acceptedAt": {".sv": "timestamp"},
            },
            "profileStatus": "submitted",
            "updatedAt": {".sv": "timestamp"},
        }

        seller_ref.update({
            "sellerProfile": profile,
            "profileStatus": "submitted",
            "updatedAt": {".sv": "timestamp"},
        })

        return jsonify({
            "success": True,
            "app": APP_NAME,
            "message": "AANVORA seller profile submitted successfully",
            "accountType": "seller",
            "profileStatus": "submitted",
        }), 200

    except Exception:
        app.logger.exception("AANVORA seller profile save failed")
        return error_response(
            "Unable to save seller profile. Please try again.",
            500,
        )


# --------------------------------------------------
# GET SELLER PROFILE
# --------------------------------------------------

@app.route("/api/seller/profile", methods=["GET"])
def get_seller_profile():
    try:
        mobile = normalize_mobile(request.args.get("mobile"))
        password = request.args.get("password")

        if (
            not mobile
            or not isinstance(password, str)
            or len(password) > 128
        ):
            return error_response("Invalid login details", 401)

        seller = aanvora_sellers_ref().child(mobile).get()

        if not isinstance(seller, dict):
            return error_response("Seller account not found", 404)

        if not verify_password(seller, password):
            return error_response("Invalid login details", 401)

        return jsonify({
            "success": True,
            "app": APP_NAME,
            "accountType": "seller",
            "name": seller.get("name", ""),
            "mobile": seller.get("mobile", mobile),
            "city": seller.get("city", ""),
            "profileStatus": seller.get("profileStatus", "incomplete"),
            "sellerProfile": seller.get("sellerProfile"),
        }), 200

    except Exception:
        app.logger.exception("AANVORA seller profile fetch failed")
        return error_response(
            "Unable to load seller profile. Please try again.",
            500,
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
                400,
            )

        if (
            not isinstance(password, str)
            or len(password) < 8
            or len(password) > 128
        ):
            return error_response(
                "Password must contain 8 to 128 characters",
                400,
            )

        # Temporary testing OTP only. Replace with a real OTP provider
        # before production release.
        expected_otp = os.environ.get("AANVORA_TEST_OTP")

        if not expected_otp:
            return error_response(
                "Password reset OTP service is not configured",
                503,
            )

        if not hmac.compare_digest(otp, expected_otp):
            return error_response("Invalid OTP", 400)

        account, account_ref, account_type = find_account(mobile)

        if account_type == "duplicate":
            return error_response(
                "Account records need support verification",
                409,
            )

        if not isinstance(account, dict) or account_ref is None:
            return error_response(
                "AANVORA account not found",
                404,
            )

        new_salt = secrets.token_hex(16)
        new_password_hash = hash_password(password, new_salt)

        account_ref.update({
            "passwordSalt": new_salt,
            "passwordHash": new_password_hash,
            "updatedAt": {".sv": "timestamp"},
        })

        return jsonify({
            "success": True,
            "app": APP_NAME,
            "message": "AANVORA password reset successfully",
            "accountType": account_type,
        }), 200

    except Exception:
        app.logger.exception("AANVORA password reset failed")
        return error_response(
            "Password reset failed. Please try again.",
            500,
        )


# --------------------------------------------------
# REQUEST SIZE ERROR
# --------------------------------------------------

@app.errorhandler(413)
def request_too_large(_error):
    return error_response(
        "Request is too large. Upload media to Firebase Storage and send only URLs.",
        413,
    )


# --------------------------------------------------
# LOCAL DEVELOPMENT
# --------------------------------------------------

if __name__ == "__main__":
    app.run(
        host="0.0.0.0",
        port=5000,
        debug=False,
    )
