
import os
import json
import re
import hashlib
import secrets
import hmac
import uuid
from urllib.parse import urlparse

from flask import Flask, request, jsonify
from flask_cors import CORS

import firebase_admin
from firebase_admin import credentials, db


# ==================================================
# FLASK + CORS
# ==================================================

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 2 * 1024 * 1024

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


# ==================================================
# CONFIGURATION
# ==================================================

APP_NAME = "AANVORA"

FIREBASE_DATABASE_URL = (
    "https://tripmate-74df9-default-rtdb."
    "asia-southeast1.firebasedatabase.app"
)

AANVORA_USERS_NODE = "annvora_signup"
AANVORA_SELLERS_NODE = "annvora_seller"
AANVORA_ORDERS_NODE = "annvora_orders"
AANVORA_PAYMENTS_NODE = "annvora_payments"

PBKDF2_ITERATIONS = 310000
MAX_CROPS_PER_SELLER = 50


# ==================================================
# FIREBASE
# ==================================================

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

    service_account_info = json.loads(service_account_json)

    credential = credentials.Certificate(
        service_account_info
    )

    firebase_admin.initialize_app(
        credential,
        {"databaseURL": FIREBASE_DATABASE_URL},
        name="annvora_backend",
    )


def firebase_app():
    initialize_firebase()
    return firebase_admin.get_app("annvora_backend")


def ref(node):
    return db.reference(node, app=firebase_app())


def users_ref():
    return ref(AANVORA_USERS_NODE)


def sellers_ref():
    return ref(AANVORA_SELLERS_NODE)


def orders_ref():
    return ref(AANVORA_ORDERS_NODE)


def payments_ref():
    return ref(AANVORA_PAYMENTS_NODE)


# ==================================================
# PASSWORD SECURITY
# ==================================================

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

    if not isinstance(salt, str):
        return False

    if not isinstance(stored_hash, str):
        return False

    entered_hash = hash_password(password, salt)

    return hmac.compare_digest(
        entered_hash,
        stored_hash,
    )


# ==================================================
# COMMON HELPERS
# ==================================================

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


def valid_positive_number(value):
    try:
        number = float(value)

        if number <= 0 or number > 100000000:
            return None

        return number

    except (TypeError, ValueError):
        return None


def valid_https_url(value):
    if value in (None, ""):
        return True

    if not isinstance(value, str) or len(value) > 2048:
        return False

    parsed = urlparse(value)

    return (
        parsed.scheme == "https"
        and bool(parsed.netloc)
    )


def error_response(message, status):
    return jsonify({
        "success": False,
        "app": APP_NAME,
        "message": message,
    }), status


def find_account(mobile):
    user_ref = users_ref().child(mobile)
    seller_ref = sellers_ref().child(mobile)

    user = user_ref.get()
    seller = seller_ref.get()

    if isinstance(user, dict) and isinstance(seller, dict):
        return None, None, "duplicate"

    if isinstance(user, dict):
        return user, user_ref, "user"

    if isinstance(seller, dict):
        return seller, seller_ref, "seller"

    return None, None, None


def authenticate_seller(data):
    if not isinstance(data, dict):
        return None, None, error_response(
            "Invalid request",
            400,
        )

    mobile = normalize_mobile(data.get("mobile"))
    password = data.get("password")

    if (
        not mobile
        or not isinstance(password, str)
        or len(password) > 128
    ):
        return None, None, error_response(
            "Invalid login details",
            401,
        )

    seller_ref = sellers_ref().child(mobile)
    seller = seller_ref.get()

    if not isinstance(seller, dict):
        return None, None, error_response(
            "Seller account not found",
            404,
        )

    if not verify_password(seller, password):
        return None, None, error_response(
            "Invalid login details",
            401,
        )

    return seller, seller_ref, None


def get_seller_query_data():
    return {
        "mobile": request.args.get("mobile"),
        "password": request.args.get("password"),
    }


def timestamp():
    return {".sv": "timestamp"}


# ==================================================
# HOME
# ==================================================

@app.route("/", methods=["GET"])
def home():
    return jsonify({
        "success": True,
        "app": APP_NAME,
        "message": "AANVORA Backend is running",
    }), 200


# ==================================================
# HEALTH
# ==================================================

@app.route("/api/health", methods=["GET"])
def health():
    try:
        initialize_firebase()

        return jsonify({
            "success": True,
            "app": APP_NAME,
            "message": "Firebase connection initialized",
            "nodes": [
                AANVORA_USERS_NODE,
                AANVORA_SELLERS_NODE,
                AANVORA_ORDERS_NODE,
                AANVORA_PAYMENTS_NODE,
            ],
        }), 200

    except Exception:
        app.logger.exception("Health check failed")

        return error_response(
            "Firebase connection failed",
            500,
        )


@app.route("/api/test", methods=["GET"])
def test():
    return jsonify({
        "success": True,
        "app": APP_NAME,
        "message": "AANVORA API working",
    }), 200


# ==================================================
# CHECK USER
# ==================================================

@app.route("/api/check-user", methods=["POST"])
def check_user():
    try:
        data = get_request_data()

        if data is None:
            return error_response("Invalid request", 400)

        mobile = normalize_mobile(data.get("mobile"))

        if not mobile:
            return error_response(
                "Invalid mobile number",
                400,
            )

        account, _, account_type = find_account(mobile)

        if account_type == "duplicate":
            return error_response(
                "Account records need support verification",
                409,
            )

        return jsonify({
            "success": True,
            "exists": account is not None,
            "accountType": account_type,
        }), 200

    except Exception:
        app.logger.exception("Account check failed")

        return error_response(
            "Unable to check account",
            500,
        )


# ==================================================
# SIGNUP
# ==================================================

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
            return error_response(
                "Invalid mobile number",
                400,
            )

        if not name:
            return error_response(
                "Enter a valid full name",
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

        if account_type not in ("user", "seller"):
            return error_response(
                "Invalid account type",
                400,
            )

        if (
            users_ref().child(mobile).get() is not None
            or sellers_ref().child(mobile).get() is not None
        ):
            return error_response(
                "Mobile number already registered",
                409,
            )

        salt = secrets.token_hex(16)

        account_ref = (
            sellers_ref().child(mobile)
            if account_type == "seller"
            else users_ref().child(mobile)
        )

        account_ref.set({
            "app": APP_NAME,
            "accountType": account_type,
            "name": name,
            "mobile": mobile,
            "city": city,
            "passwordSalt": salt,
            "passwordHash": hash_password(password, salt),
            "profileStatus": "incomplete",
            "createdAt": timestamp(),
        })

        return jsonify({
            "success": True,
            "message": "AANVORA account created successfully",
            "accountType": account_type,
        }), 201

    except Exception:
        app.logger.exception("Signup failed")

        return error_response(
            "Signup failed. Please try again.",
            500,
        )


# ==================================================
# LOGIN
# ==================================================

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
            account.get("accountType")
            or account_type
            or "user"
        )

        return jsonify({
            "success": True,
            "message": "AANVORA login successful",
            "user": {
                "name": account.get("name", ""),
                "mobile": account.get("mobile", mobile),
                "city": account.get("city", ""),
                "accountType": account_type,
                "profileStatus": account.get(
                    "profileStatus",
                    "incomplete",
                ),
            },
        }), 200

    except Exception:
        app.logger.exception("Login failed")

        return error_response(
            "Login failed. Please try again.",
            500,
        )


# ==================================================
# SAVE / UPDATE SELLER PROFILE
# ==================================================

@app.route("/api/seller/profile", methods=["POST"])
def save_seller_profile():
    try:
        data = get_request_data()

        seller, seller_ref, auth_error = authenticate_seller(
            data
        )

        if auth_error:
            return auth_error

        farm_name = clean_text(data.get("farmName"), 100)
        farm_location = clean_text(
            data.get("farmLocation"),
            250,
        )
        farm_size = clean_text(data.get("farmSize"), 50)
        ownership = clean_text(data.get("ownership"), 80)
        farming_type = clean_text(
            data.get("farmingType"),
            100,
        )

        if not farm_location:
            return error_response(
                "Farm location is required",
                400,
            )

        if not ownership or not farming_type:
            return error_response(
                "Select farm ownership and farming type",
                400,
            )

        crops = data.get("crops")

        if not isinstance(crops, list) or not crops:
            return error_response(
                "Add at least one crop",
                400,
            )

        if len(crops) > MAX_CROPS_PER_SELLER:
            return error_response(
                "Maximum 50 crops are allowed",
                400,
            )

        clean_crops = []

        for index, crop in enumerate(crops):
            if not isinstance(crop, dict):
                return error_response(
                    f"Invalid crop at item {index + 1}",
                    400,
                )

            crop_name = clean_text(
                crop.get("cropName"),
                100,
            )
            category = clean_text(
                crop.get("category"),
                100,
            )
            variety = clean_text(
                crop.get("variety"),
                100,
            )
            banana_type = clean_text(
                crop.get("bananaType"),
                50,
            )

            quantity = valid_positive_number(
                crop.get("quantity")
            )
            price = valid_positive_number(
                crop.get("pricePerKg")
            )

            if not crop_name or not category:
                return error_response(
                    f"Crop name and category required at item {index + 1}",
                    400,
                )

            if quantity is None or price is None:
                return error_response(
                    f"Invalid quantity or price for {crop_name}",
                    400,
                )

            photo_url = crop.get("photoUrl", "")
            video_url = crop.get("videoUrl", "")

            if (
                not valid_https_url(photo_url)
                or not valid_https_url(video_url)
            ):
                return error_response(
                    f"Invalid media URL for {crop_name}",
                    400,
                )

            clean_crops.append({
                "cropId": clean_text(
                    crop.get("cropId"),
                    100,
                ) or uuid.uuid4().hex,
                "cropName": crop_name,
                "category": category,
                "variety": variety,
                "bananaType": banana_type,
                "quantity": quantity,
                "pricePerKg": price,
                "photoUrl": photo_url or "",
                "videoUrl": video_url or "",
                "status": crop.get("status", "active"),
            })

        pickup = data.get("pickup")

        if not isinstance(pickup, dict):
            return error_response(
                "Pickup details are required",
                400,
            )

        pickup_name = clean_text(
            pickup.get("contactName"),
            100,
        )
        pickup_mobile = normalize_mobile(
            pickup.get("mobile")
        )
        pickup_address = clean_text(
            pickup.get("address"),
            500,
        )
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
                "Enter valid pickup details",
                400,
            )

        if data.get("policyAccepted") is not True:
            return error_response(
                "Please accept all seller policies",
                400,
            )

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
                "acceptedAt": timestamp(),
            },
            "profileStatus": "submitted",
            "updatedAt": timestamp(),
        }

        seller_ref.update({
            "sellerProfile": profile,
            "profileStatus": "submitted",
            "updatedAt": timestamp(),
        })

        return jsonify({
            "success": True,
            "message": "Seller profile submitted successfully",
            "accountType": "seller",
            "profileStatus": "submitted",
            "sellerProfile": profile,
        }), 200

    except Exception:
        app.logger.exception("Seller profile save failed")

        return error_response(
            "Unable to save seller profile",
            500,
        )


# ==================================================
# GET SELLER PROFILE
# ==================================================

@app.route("/api/seller/profile", methods=["GET"])
def get_seller_profile():
    try:
        seller, _, auth_error = authenticate_seller(
            get_seller_query_data()
        )

        if auth_error:
            return auth_error

        return jsonify({
            "success": True,
            "accountType": "seller",
            "name": seller.get("name", ""),
            "mobile": seller.get("mobile", ""),
            "city": seller.get("city", ""),
            "profileStatus": seller.get(
                "profileStatus",
                "incomplete",
            ),
            "sellerProfile": seller.get("sellerProfile"),
        }), 200

    except Exception:
        app.logger.exception("Get seller profile failed")

        return error_response(
            "Unable to load seller profile",
            500,
        )


# ==================================================
# SELLER DASHBOARD
# ==================================================

@app.route("/api/seller/dashboard", methods=["GET"])
def seller_dashboard():
    try:
        seller, _, auth_error = authenticate_seller(
            get_seller_query_data()
        )

        if auth_error:
            return auth_error

        mobile = seller.get("mobile")
        profile = seller.get("sellerProfile") or {}

        crops = profile.get("crops", [])
        active_crops = [
            crop for crop in crops
            if crop.get("status", "active") == "active"
        ]

        all_orders = orders_ref().get() or {}

        seller_orders = []

        if isinstance(all_orders, dict):
            for order_id, order in all_orders.items():
                if (
                    isinstance(order, dict)
                    and str(order.get("sellerMobile", "")) == str(mobile)
                ):
                    order_copy = dict(order)
                    order_copy["orderId"] = order_id
                    seller_orders.append(order_copy)

        counts = {
            "total": len(seller_orders),
            "pending": 0,
            "upcoming": 0,
            "completed": 0,
            "past": 0,
        }

        for order in seller_orders:
            status = str(
                order.get("status", "")
            ).lower()

            if status == "pending":
                counts["pending"] += 1
            elif status in ("confirmed", "upcoming", "preparing", "ready_for_pickup"):
                counts["upcoming"] += 1
            elif status == "completed":
                counts["completed"] += 1
            elif status in ("cancelled", "rejected", "past"):
                counts["past"] += 1

        return jsonify({
            "success": True,
            "app": APP_NAME,
            "seller": {
                "name": seller.get("name", ""),
                "mobile": mobile,
                "city": seller.get("city", ""),
                "profileStatus": seller.get(
                    "profileStatus",
                    "incomplete",
                ),
            },
            "farm": profile.get("farm", {}),
            "pickup": profile.get("pickup", {}),
            "cropSummary": {
                "total": len(crops),
                "active": len(active_crops),
                "paused": len(crops) - len(active_crops),
            },
            "orderSummary": counts,
            "orders": seller_orders,
        }), 200

    except Exception:
        app.logger.exception("Seller dashboard failed")

        return error_response(
            "Unable to load seller dashboard",
            500,
        )


# ==================================================
# SELLER CROP MANAGEMENT
# ==================================================

@app.route("/api/seller/crops", methods=["POST"])
def manage_seller_crops():
    try:
        data = get_request_data()

        seller, seller_ref, auth_error = authenticate_seller(
            data
        )

        if auth_error:
            return auth_error

        profile = seller.get("sellerProfile") or {}
        crops = profile.get("crops", [])

        if not isinstance(crops, list):
            crops = []

        action = clean_text(
            data.get("action"),
            30,
        ).lower()

        crop_id = clean_text(
            data.get("cropId"),
            100,
        )

        if action == "add":
            if len(crops) >= MAX_CROPS_PER_SELLER:
                return error_response(
                    "Maximum 50 crops are allowed",
                    400,
                )

            crop_name = clean_text(
                data.get("cropName"),
                100,
            )
            category = clean_text(
                data.get("category"),
                100,
            )
            quantity = valid_positive_number(
                data.get("quantity")
            )
            price = valid_positive_number(
                data.get("pricePerKg")
            )

            if not crop_name or not category:
                return error_response(
                    "Crop name and category are required",
                    400,
                )

            if quantity is None or price is None:
                return error_response(
                    "Enter valid quantity and price",
                    400,
                )

            crop = {
                "cropId": uuid.uuid4().hex,
                "cropName": crop_name,
                "category": category,
                "variety": clean_text(
                    data.get("variety"),
                    100,
                ),
                "bananaType": clean_text(
                    data.get("bananaType"),
                    50,
                ),
                "quantity": quantity,
                "pricePerKg": price,
                "photoUrl": data.get("photoUrl", ""),
                "videoUrl": data.get("videoUrl", ""),
                "status": "active",
                "createdAt": timestamp(),
            }

            if (
                not valid_https_url(crop["photoUrl"])
                or not valid_https_url(crop["videoUrl"])
            ):
                return error_response(
                    "Media URLs must use HTTPS",
                    400,
                )

            crops.append(crop)

        elif action in ("edit", "update"):
            found = False

            for index, crop in enumerate(crops):
                if crop.get("cropId") == crop_id:
                    found = True

                    for field in (
                        "cropName",
                        "category",
                        "variety",
                        "bananaType",
                        "photoUrl",
                        "videoUrl",
                    ):
                        if field in data:
                            crop[field] = clean_text(
                                data[field],
                                2048 if field.endswith("Url") else 100,
                            )

                    if "quantity" in data:
                        quantity = valid_positive_number(
                            data.get("quantity")
                        )

                        if quantity is None:
                            return error_response(
                                "Invalid crop quantity",
                                400,
                            )

                        crop["quantity"] = quantity

                    if "pricePerKg" in data:
                        price = valid_positive_number(
                            data.get("pricePerKg")
                        )

                        if price is None:
                            return error_response(
                                "Invalid crop price",
                                400,
                            )

                        crop["pricePerKg"] = price

                    if (
                        not valid_https_url(crop.get("photoUrl", ""))
                        or not valid_https_url(crop.get("videoUrl", ""))
                    ):
                        return error_response(
                            "Media URLs must use HTTPS",
                            400,
                        )

                    crops[index] = crop
                    break

            if not found:
                return error_response(
                    "Crop not found",
                    404,
                )

        elif action in ("pause", "resume"):
            found = False

            for crop in crops:
                if crop.get("cropId") == crop_id:
                    crop["status"] = (
                        "paused" if action == "pause" else "active"
                    )
                    found = True
                    break

            if not found:
                return error_response(
                    "Crop not found",
                    404,
                )

        elif action == "delete":
            original_length = len(crops)

            crops = [
                crop for crop in crops
                if crop.get("cropId") != crop_id
            ]

            if len(crops) == original_length:
                return error_response(
                    "Crop not found",
                    404,
                )

        else:
            return error_response(
                "Invalid crop action",
                400,
            )

        profile["crops"] = crops
        profile["updatedAt"] = timestamp()

        seller_ref.update({
            "sellerProfile": profile,
            "updatedAt": timestamp(),
        })

        return jsonify({
            "success": True,
            "message": "Crop details updated successfully",
            "crops": crops,
        }), 200

    except Exception:
        app.logger.exception("Crop management failed")

        return error_response(
            "Unable to update crop details",
            500,
        )


# ==================================================
# SELLER ORDERS
# ==================================================

@app.route("/api/seller/orders", methods=["GET"])
def seller_orders():
    try:
        seller, _, auth_error = authenticate_seller(
            get_seller_query_data()
        )

        if auth_error:
            return auth_error

        mobile = seller.get("mobile")
        all_orders = orders_ref().get() or {}

        result = []

        if isinstance(all_orders, dict):
            for order_id, order in all_orders.items():
                if (
                    isinstance(order, dict)
                    and str(order.get("sellerMobile", "")) == str(mobile)
                ):
                    item = dict(order)
                    item["orderId"] = order_id
                    result.append(item)

        filter_status = clean_text(
            request.args.get("status"),
            30,
        ).lower()

        if filter_status:
            result = [
                order for order in result
                if str(order.get("status", "")).lower()
                == filter_status
            ]

        return jsonify({
            "success": True,
            "orders": result,
            "total": len(result),
        }), 200

    except Exception:
        app.logger.exception("Seller orders failed")

        return error_response(
            "Unable to load seller orders",
            500,
        )


# ==================================================
# SELLER ORDER STATUS UPDATE
# ==================================================

@app.route("/api/seller/orders/status", methods=["POST"])
def update_seller_order_status():
    try:
        data = get_request_data()

        seller, _, auth_error = authenticate_seller(data)

        if auth_error:
            return auth_error

        order_id = clean_text(
            data.get("orderId"),
            150,
        )
        new_status = clean_text(
            data.get("status"),
            50,
        ).lower()

        allowed_statuses = {
            "confirmed",
            "preparing",
            "ready_for_pickup",
            "completed",
        }

        if not order_id:
            return error_response(
                "Order ID is required",
                400,
            )

        if new_status not in allowed_statuses:
            return error_response(
                "Invalid order status",
                400,
            )

        order_ref = orders_ref().child(order_id)
        order = order_ref.get()

        if not isinstance(order, dict):
            return error_response(
                "Order not found",
                404,
            )

        if str(order.get("sellerMobile", "")) != str(
            seller.get("mobile", "")
        ):
            return error_response(
                "You cannot update this order",
                403,
            )

        current_status = str(
            order.get("status", "")
        ).lower()

        transitions = {
            "pending": ["confirmed"],
            "confirmed": ["preparing"],
            "preparing": ["ready_for_pickup"],
            "ready_for_pickup": ["completed"],
        }

        if new_status not in transitions.get(
            current_status,
            [],
        ):
            return error_response(
                "This order status change is not allowed",
                400,
            )

        order_ref.update({
            "status": new_status,
            "sellerUpdatedAt": timestamp(),
        })

        return jsonify({
            "success": True,
            "message": "Order status updated",
            "orderId": order_id,
            "status": new_status,
        }), 200

    except Exception:
        app.logger.exception("Order status update failed")

        return error_response(
            "Unable to update order",
            500,
        )


# ==================================================
# SELLER BANK / UPI DETAILS
# ==================================================

@app.route("/api/seller/bank", methods=["GET"])
def get_seller_bank():
    try:
        seller, _, auth_error = authenticate_seller(
            get_seller_query_data()
        )

        if auth_error:
            return auth_error

        bank = (
            seller.get("sellerProfile", {}).get("bankDetails")
            or {}
        )

        # Never return the full account number.
        safe_bank = dict(bank)

        if safe_bank.get("accountNumber"):
            safe_bank["accountNumber"] = (
                "XXXXXX" + str(safe_bank["accountNumber"])[-4:]
            )

        return jsonify({
            "success": True,
            "bankDetails": safe_bank,
        }), 200

    except Exception:
        app.logger.exception("Get bank details failed")

        return error_response(
            "Unable to load bank details",
            500,
        )


@app.route("/api/seller/bank", methods=["POST"])
def save_seller_bank():
    try:
        data = get_request_data()

        seller, seller_ref, auth_error = authenticate_seller(
            data
        )

        if auth_error:
            return auth_error

        account_holder = clean_text(
            data.get("accountHolder"),
            100,
        )
        account_number = re.sub(
            r"\s",
            "",
            str(data.get("accountNumber") or ""),
        )
        ifsc = clean_text(
            data.get("ifsc"),
            20,
        ).upper()
        upi_id = clean_text(
            data.get("upiId"),
            100,
        )

        if not account_holder:
            return error_response(
                "Account holder name is required",
                400,
            )

        if not re.fullmatch(r"\d{9,18}", account_number):
            return error_response(
                "Enter a valid bank account number",
                400,
            )

        if not re.fullmatch(
            r"[A-Z]{4}0[A-Z0-9]{6}",
            ifsc,
        ):
            return error_response(
                "Enter a valid IFSC code",
                400,
            )

        if upi_id and not re.fullmatch(
            r"[A-Za-z0-9._-]{2,256}@[A-Za-z]{2,64}",
            upi_id,
        ):
            return error_response(
                "Enter a valid UPI ID",
                400,
            )

        profile = seller.get("sellerProfile") or {}

        # IMPORTANT:
        # This stores the account number in Firebase.
        # Use encrypted storage and restrict database access
        # before enabling real payouts in production.
        bank_details = {
            "accountHolder": account_holder,
            "accountNumber": account_number,
            "accountLast4": account_number[-4:],
            "ifsc": ifsc,
            "upiId": upi_id,
            "updatedAt": timestamp(),
        }

        profile["bankDetails"] = bank_details

        seller_ref.update({
            "sellerProfile": profile,
            "updatedAt": timestamp(),
        })

        return jsonify({
            "success": True,
            "message": "Bank details saved successfully",
            "bankDetails": {
                "accountHolder": account_holder,
                "accountNumber": "XXXXXX" + account_number[-4:],
                "ifsc": ifsc,
                "upiId": upi_id,
            },
        }), 200

    except Exception:
        app.logger.exception("Save bank details failed")

        return error_response(
            "Unable to save bank details",
            500,
        )


# ==================================================
# SELLER PAYMENT HISTORY
# ==================================================

@app.route("/api/seller/payments", methods=["GET"])
def seller_payments():
    try:
        seller, _, auth_error = authenticate_seller(
            get_seller_query_data()
        )

        if auth_error:
            return auth_error

        mobile = seller.get("mobile")
        all_payments = payments_ref().get() or {}

        result = []

        if isinstance(all_payments, dict):
            for payment_id, payment in all_payments.items():
                if (
                    isinstance(payment, dict)
                    and str(payment.get("sellerMobile", "")) == str(mobile)
                ):
                    item = dict(payment)
                    item["paymentId"] = payment_id
                    result.append(item)

        total_paid = 0.0

        for payment in result:
            if str(payment.get("status", "")).lower() == "paid":
                try:
                    total_paid += float(payment.get("amount", 0))
                except (TypeError, ValueError):
                    pass

        return jsonify({
            "success": True,
            "payments": result,
            "totalPayments": len(result),
            "totalPaid": total_paid,
        }), 200

    except Exception:
        app.logger.exception("Seller payment history failed")

        return error_response(
            "Unable to load payment history",
            500,
        )


# ==================================================
# FORGOT PASSWORD / RESET PASSWORD
# ==================================================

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
            return error_response(
                "Invalid mobile number",
                400,
            )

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

        expected_otp = os.environ.get(
            "AANVORA_TEST_OTP"
        )

        if not expected_otp:
            return error_response(
                "Password reset OTP service is not configured",
                503,
            )

        if not hmac.compare_digest(
            otp,
            expected_otp,
        ):
            return error_response(
                "Invalid OTP",
                400,
            )

        account, account_ref, account_type = find_account(
            mobile
        )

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

        account_ref.update({
            "passwordSalt": new_salt,
            "passwordHash": hash_password(
                password,
                new_salt,
            ),
            "updatedAt": timestamp(),
        })

        return jsonify({
            "success": True,
            "message": "Password reset successfully",
            "accountType": account_type,
        }), 200

    except Exception:
        app.logger.exception("Password reset failed")

        return error_response(
            "Password reset failed",
            500,
        )


# ==================================================
# REQUEST SIZE ERROR
# ==================================================

@app.errorhandler(413)
def request_too_large(_error):
    return error_response(
        "Request is too large. Upload media to Firebase Storage and send only URLs.",
        413,
    )


# ==================================================
# GLOBAL ERROR HANDLER
# ==================================================

@app.errorhandler(404)
def not_found(_error):
    return error_response(
        "API endpoint not found",
        404,
    )


# ==================================================
# LOCAL DEVELOPMENT
# ==================================================

if __name__ == "__main__":
    app.run(
        host="0.0.0.0",
        port=5000,
        debug=False,
    )
