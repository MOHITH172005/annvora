import os
import json
import re
import hashlib
import secrets
import hmac
import uuid
import math
from datetime import datetime, timedelta, timezone
import base64
from urllib.parse import urlparse

from flask import Flask, request, jsonify
from flask_cors import CORS
import firebase_admin
from firebase_admin import credentials, db

try:
    from cryptography.fernet import Fernet, InvalidToken
except Exception:  # Bank endpoints fail closed if cryptography is not installed.
    Fernet = None
    InvalidToken = Exception

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 2 * 1024 * 1024
CORS(app, resources={r"/api/*": {"origins": "*", "methods": ["GET", "POST", "OPTIONS"], "allow_headers": ["Content-Type", "Authorization"]}})

APP_NAME = "AANVORA"
FIREBASE_DATABASE_URL = "https://tripmate-74df9-default-rtdb.asia-southeast1.firebasedatabase.app"
USERS_NODE = "annvora_signup"
SELLERS_NODE = "annvora_seller"
ORDERS_NODE = "annvora_orders"
PAYMENTS_NODE = "annvora_payments"
PBKDF2_ITERATIONS = 310000
MAX_CROPS_PER_SELLER = 50

# ---------------- Firebase ----------------
def initialize_firebase():
    try:
        firebase_admin.get_app("annvora_backend")
        return
    except ValueError:
        pass
    raw = os.environ.get("FIREBASE_SERVICE_ACCOUNT")
    if not raw:
        raise RuntimeError("FIREBASE_SERVICE_ACCOUNT is not configured")
    info = json.loads(raw)
    firebase_admin.initialize_app(credentials.Certificate(info), {"databaseURL": FIREBASE_DATABASE_URL}, name="annvora_backend")


def ref(node):
    initialize_firebase()
    return db.reference(node, app=firebase_admin.get_app("annvora_backend"))


def users_ref(): return ref(USERS_NODE)
def sellers_ref(): return ref(SELLERS_NODE)
def orders_ref(): return ref(ORDERS_NODE)
def payments_ref(): return ref(PAYMENTS_NODE)

# ---------------- Common helpers ----------------
def timestamp(): return {".sv": "timestamp"}


def response_error(message, status):
    return jsonify({"success": False, "app": APP_NAME, "message": message}), status


def body():
    value = request.get_json(silent=True)
    return value if isinstance(value, dict) else None


def clean_text(value, limit=500):
    return value.strip()[:limit] if isinstance(value, str) else ""


def normalize_mobile(value):
    mobile = re.sub(r"\D", "", str(value or ""))
    return mobile if 10 <= len(mobile) <= 15 else None


def positive_number(value):
    try:
        n = float(value)
        return n if 0 < n <= 100000000 else None
    except (TypeError, ValueError):
        return None


def valid_https_url(value):
    if value in (None, ""):
        return True
    if not isinstance(value, str) or len(value) > 2048:
        return False
    parsed = urlparse(value)
    return parsed.scheme == "https" and bool(parsed.netloc)


def hash_password(password, salt):
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), PBKDF2_ITERATIONS).hex()


def verify_password(account, password):
    salt, saved = account.get("passwordSalt"), account.get("passwordHash")
    if not isinstance(salt, str) or not isinstance(saved, str):
        return False
    return hmac.compare_digest(hash_password(password, salt), saved)


def find_account(mobile):
    uref, sref = users_ref().child(mobile), sellers_ref().child(mobile)
    user, seller = uref.get(), sref.get()
    if isinstance(user, dict) and isinstance(seller, dict): return None, None, "duplicate"
    if isinstance(user, dict): return user, uref, "user"
    if isinstance(seller, dict): return seller, sref, "seller"
    return None, None, None


def credentials_from_request(data=None):
    data = data or {}
    mobile = data.get("mobile")
    password = data.get("password")
    header = request.headers.get("Authorization", "")
    if header.startswith("Basic "):
        try:
            decoded = base64.b64decode(header[6:]).decode("utf-8")
            mobile, password = decoded.split(":", 1)
        except Exception:
            pass
    if not mobile:
        mobile = request.args.get("mobile")
    if not password:
        password = request.args.get("password")
    return normalize_mobile(mobile), password


def authenticate_seller(data=None):
    mobile, password = credentials_from_request(data)
    if not mobile or not isinstance(password, str) or len(password) > 128:
        return None, None, response_error("Invalid login details", 401)
    seller_ref = sellers_ref().child(mobile)
    seller = seller_ref.get()
    if not isinstance(seller, dict):
        return None, None, response_error("Seller account not found", 404)
    if not verify_password(seller, password):
        return None, None, response_error("Invalid login details", 401)
    return seller, seller_ref, None


def seller_query_data():
    return {"mobile": request.args.get("mobile"), "password": request.args.get("password")}


def bank_cipher():
    if Fernet is None:
        raise RuntimeError("Install cryptography package to enable encrypted bank storage")
    key = os.environ.get("BANK_ENCRYPTION_KEY", "").strip()
    if not key:
        raise RuntimeError("BANK_ENCRYPTION_KEY is not configured")
    try:
        return Fernet(key.encode())
    except Exception as exc:
        raise RuntimeError("BANK_ENCRYPTION_KEY is invalid") from exc

# ---------------- Basic endpoints ----------------
@app.get("/")
def home():
    return jsonify({"success": True, "app": APP_NAME, "message": "AANVORA Backend is running"})


@app.get("/api/health")
def health():
    try:
        initialize_firebase()
        return jsonify({"success": True, "app": APP_NAME, "message": "Firebase connection initialized", "nodes": [USERS_NODE, SELLERS_NODE, ORDERS_NODE, PAYMENTS_NODE]})
    except Exception:
        app.logger.exception("Health check failed")
        return response_error("Firebase connection failed", 500)


@app.get("/api/test")
def test():
    return jsonify({"success": True, "app": APP_NAME, "message": "AANVORA API working"})


@app.post("/api/check-user")
def check_user():
    try:
        data = body()
        if data is None: return response_error("Invalid request", 400)
        mobile = normalize_mobile(data.get("mobile"))
        if not mobile: return response_error("Invalid mobile number", 400)
        account, _, kind = find_account(mobile)
        if kind == "duplicate": return response_error("Account records need support verification", 409)
        return jsonify({"success": True, "exists": account is not None, "accountType": kind})
    except Exception:
        app.logger.exception("Account check failed")
        return response_error("Unable to check account", 500)


@app.post("/api/signup")
def signup():
    try:
        data = body()
        if data is None: return response_error("Invalid request", 400)
        mobile, name = normalize_mobile(data.get("mobile")), clean_text(data.get("name"), 100)
        city, password = clean_text(data.get("city"), 100), data.get("password")
        kind = clean_text(data.get("accountType") or "user", 20).lower()
        if not mobile: return response_error("Invalid mobile number", 400)
        if not name: return response_error("Enter a valid full name", 400)
        if not isinstance(password, str) or not 8 <= len(password) <= 128:
            return response_error("Password must contain 8 to 128 characters", 400)
        if kind not in ("user", "seller"): return response_error("Invalid account type", 400)
        if users_ref().child(mobile).get() is not None or sellers_ref().child(mobile).get() is not None:
            return response_error("Mobile number already registered", 409)
        salt = secrets.token_hex(16)
        target = sellers_ref() if kind == "seller" else users_ref()
        target.child(mobile).set({"app": APP_NAME, "accountType": kind, "name": name, "mobile": mobile, "city": city, "passwordSalt": salt, "passwordHash": hash_password(password, salt), "profileStatus": "incomplete", "createdAt": timestamp()})
        return jsonify({"success": True, "message": "AANVORA account created successfully", "accountType": kind}), 201
    except Exception:
        app.logger.exception("Signup failed")
        return response_error("Signup failed. Please try again.", 500)


@app.post("/api/login")
def login():
    try:
        data = body()
        if data is None: return response_error("Invalid request", 400)
        mobile, password = normalize_mobile(data.get("mobile")), data.get("password")
        if not mobile or not isinstance(password, str) or len(password) > 128:
            return response_error("Invalid mobile number or password", 401)
        account, _, kind = find_account(mobile)
        if kind == "duplicate": return response_error("Account records need support verification", 409)
        if not isinstance(account, dict) or not verify_password(account, password):
            return response_error("Invalid mobile number or password", 401)
        kind = account.get("accountType") or kind or "user"
        return jsonify({"success": True, "message": "AANVORA login successful", "user": {"name": account.get("name", ""), "mobile": account.get("mobile", mobile), "city": account.get("city", ""), "accountType": kind, "profileStatus": account.get("profileStatus", "incomplete")}})
    except Exception:
        app.logger.exception("Login failed")
        return response_error("Login failed. Please try again.", 500)

def _coordinate(value, minimum, maximum):
    if value in (None, ""):
        return None
    try:
        number = float(value)
        return number if math.isfinite(number) and minimum <= number <= maximum else None
    except (TypeError, ValueError):
        return None


def distance_km(lat1, lon1, lat2, lon2):
    """Great-circle distance between buyer and seller coordinates."""
    radius = 6371.0088
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dp = math.radians(lat2 - lat1)
    dl = math.radians(lon2 - lon1)
    a = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return radius * 2 * math.atan2(math.sqrt(a), math.sqrt(1 - a))


# ---------------- Seller profile ----------------
def sanitize_crop(crop, index):
    if not isinstance(crop, dict): raise ValueError(f"Invalid crop at item {index + 1}")
    name, category = clean_text(crop.get("cropName"), 100), clean_text(crop.get("category"), 100)
    qty, price = positive_number(crop.get("quantity")), positive_number(crop.get("pricePerKg"))
    photo, video = crop.get("photoUrl", ""), crop.get("videoUrl", "")
    if not name or not category: raise ValueError(f"Crop name and category required at item {index + 1}")
    if qty is None or price is None: raise ValueError(f"Invalid quantity or price for {name}")
    if not valid_https_url(photo) or not valid_https_url(video): raise ValueError(f"Invalid media URL for {name}")
    status = crop.get("status", "active")
    if status not in ("active", "paused"): status = "active"
    return {"cropId": clean_text(crop.get("cropId"), 100) or uuid.uuid4().hex, "cropName": name, "category": category, "variety": clean_text(crop.get("variety"), 100), "bananaType": clean_text(crop.get("bananaType"), 50), "quantity": qty, "pricePerKg": price, "photoUrl": photo or "", "videoUrl": video or "", "status": status, "createdAt": crop.get("createdAt", timestamp())}


@app.post("/api/seller/profile")
def save_seller_profile():
    try:
        data = body()
        seller, seller_ref, err = authenticate_seller(data)
        if err: return err
        farm = {"farmName": clean_text(data.get("farmName"), 100), "farmLocation": clean_text(data.get("farmLocation"), 250), "farmSize": clean_text(data.get("farmSize"), 50), "ownership": clean_text(data.get("ownership"), 80), "farmingType": clean_text(data.get("farmingType"), 100), "latitude": _coordinate(data.get("latitude"), -90, 90), "longitude": _coordinate(data.get("longitude"), -180, 180)}
        if not farm["farmLocation"]: return response_error("Farm location is required", 400)
        if not farm["ownership"] or not farm["farmingType"]: return response_error("Select farm ownership and farming type", 400)
        raw_crops = data.get("crops")
        if not isinstance(raw_crops, list) or not raw_crops: return response_error("Add at least one crop", 400)
        if len(raw_crops) > MAX_CROPS_PER_SELLER: return response_error("Maximum 50 crops are allowed", 400)
        crops = [sanitize_crop(c, i) for i, c in enumerate(raw_crops)]
        pickup = data.get("pickup")
        if not isinstance(pickup, dict): return response_error("Pickup details are required", 400)
        pickup_lat = _coordinate(pickup.get("latitude"), -90, 90)
        pickup_lng = _coordinate(pickup.get("longitude"), -180, 180)
        if (pickup_lat is None) != (pickup_lng is None):
            return response_error("Enter both pickup latitude and longitude", 400)
        pickup_data = {"contactName": clean_text(pickup.get("contactName"), 100), "mobile": normalize_mobile(pickup.get("mobile")), "address": clean_text(pickup.get("address"), 500), "pincode": re.sub(r"\D", "", str(pickup.get("pincode") or "")), "latitude": pickup_lat, "longitude": pickup_lng}
        if not pickup_data["contactName"] or not pickup_data["mobile"] or not pickup_data["address"] or not re.fullmatch(r"\d{6}", pickup_data["pincode"]):
            return response_error("Enter valid pickup details", 400)
        if data.get("policyAccepted") is not True: return response_error("Please accept all seller policies", 400)
        old_profile = seller.get("sellerProfile") or {}
        profile = {"farm": farm, "crops": crops, "pickup": pickup_data, "packingAgreement": {"policyAccepted": True, "acceptedAt": (old_profile.get("packingAgreement") or {}).get("acceptedAt", timestamp())}, "profileStatus": "submitted", "updatedAt": timestamp()}
        if old_profile.get("bankDetails"): profile["bankDetails"] = old_profile["bankDetails"]
        if old_profile.get("expressDelivery"): profile["expressDelivery"] = old_profile["expressDelivery"]
        seller_ref.update({"sellerProfile": profile, "profileStatus": "submitted", "updatedAt": timestamp()})
        return jsonify({"success": True, "message": "Seller profile submitted successfully", "accountType": "seller", "profileStatus": "submitted", "sellerProfile": profile})
    except ValueError as exc:
        return response_error(str(exc), 400)
    except Exception:
        app.logger.exception("Seller profile save failed")
        return response_error("Unable to save seller profile", 500)


@app.get("/api/seller/profile")
def get_seller_profile():
    try:
        seller, _, err = authenticate_seller(seller_query_data())
        if err: return err
        return jsonify({"success": True, "accountType": "seller", "name": seller.get("name", ""), "mobile": seller.get("mobile", ""), "city": seller.get("city", ""), "profileStatus": seller.get("profileStatus", "incomplete"), "sellerProfile": seller.get("sellerProfile")})
    except Exception:
        app.logger.exception("Get seller profile failed")
        return response_error("Unable to load seller profile", 500)


@app.post("/api/seller/express-delivery")
def set_seller_express_delivery():
    """Seller-controlled Express Delivery availability."""
    try:
        data = body()
        if data is None:
            return response_error("Invalid request", 400)
        seller, seller_ref, err = authenticate_seller(data)
        if err:
            return err
        if seller.get("profileStatus") != "submitted":
            return response_error("Complete your seller profile before enabling Express Delivery", 400)
        enabled = data.get("enabled")
        if not isinstance(enabled, bool):
            return response_error("enabled must be true or false", 400)
        profile = seller.get("sellerProfile") or {}
        express = {
            "enabled": enabled,
            "serviceRadiusKm": 10,
            "deliveryTimeLimitHours": 2,
            "updatedAt": timestamp(),
        }
        profile["expressDelivery"] = express
        seller_ref.update({"sellerProfile": profile, "updatedAt": timestamp()})
        return jsonify({"success": True, "message": "Express Delivery setting updated", "expressDelivery": express})
    except Exception:
        app.logger.exception("Express Delivery setting failed")
        return response_error("Unable to update Express Delivery", 500)


@app.post("/api/express/availability")
def check_express_delivery_availability():
    """Buyer app calls this before showing Express Delivery for a seller."""
    try:
        data = body()
        if data is None:
            return response_error("Invalid request", 400)
        seller_mobile = normalize_mobile(data.get("sellerMobile"))
        buyer_lat = _coordinate(data.get("buyerLatitude"), -90, 90)
        buyer_lng = _coordinate(data.get("buyerLongitude"), -180, 180)
        if not seller_mobile or buyer_lat is None or buyer_lng is None:
            return response_error("Valid seller mobile and buyer coordinates are required", 400)
        seller = sellers_ref().child(seller_mobile).get()
        if not isinstance(seller, dict):
            return response_error("Seller not found", 404)
        profile = seller.get("sellerProfile") or {}
        express = profile.get("expressDelivery") or {}
        farm = profile.get("farm") or {}
        if express.get("enabled") is not True:
            return jsonify({"success": True, "available": False, "reason": "seller_disabled"})
        seller_lat = _coordinate(farm.get("latitude"), -90, 90)
        seller_lng = _coordinate(farm.get("longitude"), -180, 180)
        if seller_lat is None or seller_lng is None:
            return jsonify({"success": True, "available": False, "reason": "seller_location_not_set"})
        distance = distance_km(seller_lat, seller_lng, buyer_lat, buyer_lng)
        available = distance <= float(express.get("serviceRadiusKm", 10))
        return jsonify({
            "success": True,
            "available": available,
            "distanceKm": round(distance, 2),
            "serviceRadiusKm": 10,
            "deliveryTimeLimitHours": 2 if available else None,
            "reason": None if available else "outside_service_radius",
        })
    except Exception:
        app.logger.exception("Express availability check failed")
        return response_error("Unable to check Express Delivery availability", 500)


def add_express_delivery_deadline(order):
    """Call this inside the buyer order-creation handler before saving an order.

    `createdAt` must be set by Firebase on the saved order. This helper records
    an explicit two-hour SLA marker for order workflows that create orders.
    """
    order["expressDelivery"] = True
    order["deliveryTimeLimitHours"] = 2
    order["deliveryDueAt"] = (datetime.now(timezone.utc) + timedelta(hours=2)).isoformat()
    order["deliverySlaStatus"] = "within_two_hours"
    return order

# ---------------- Seller dashboard and crops ----------------
def seller_orders_for(mobile):
    raw = orders_ref().get() or {}
    result = []
    if isinstance(raw, dict):
        for order_id, order in raw.items():
            if isinstance(order, dict) and str(order.get("sellerMobile", "")) == str(mobile):
                item = dict(order); item["orderId"] = order_id; result.append(item)
    result.sort(key=lambda x: str(x.get("createdAt", "")), reverse=True)
    return result


@app.get("/api/seller/dashboard")
def seller_dashboard():
    try:
        seller, _, err = authenticate_seller(seller_query_data())
        if err: return err
        profile = seller.get("sellerProfile") or {}
        crops = profile.get("crops", []) if isinstance(profile.get("crops", []), list) else []
        orders = seller_orders_for(seller.get("mobile"))
        counts = {"total": len(orders), "pending": 0, "upcoming": 0, "completed": 0, "past": 0}
        for order in orders:
            status = str(order.get("status", "")).lower()
            if status == "pending": counts["pending"] += 1
            elif status in ("confirmed", "upcoming", "preparing", "ready_for_pickup"): counts["upcoming"] += 1
            elif status == "completed": counts["completed"] += 1
            elif status in ("cancelled", "rejected", "past"): counts["past"] += 1
        return jsonify({"success": True, "app": APP_NAME, "seller": {"name": seller.get("name", ""), "mobile": seller.get("mobile", ""), "city": seller.get("city", ""), "profileStatus": seller.get("profileStatus", "incomplete")}, "farm": profile.get("farm", {}), "pickup": profile.get("pickup", {}), "cropSummary": {"total": len(crops), "active": sum(1 for c in crops if c.get("status", "active") == "active"), "paused": sum(1 for c in crops if c.get("status") == "paused")}, "orderSummary": counts, "orders": orders})
    except Exception:
        app.logger.exception("Seller dashboard failed")
        return response_error("Unable to load seller dashboard", 500)


@app.post("/api/seller/crops")
def manage_seller_crops():
    try:
        data = body()
        seller, seller_ref, err = authenticate_seller(data)
        if err: return err
        profile = seller.get("sellerProfile") or {}
        crops = profile.get("crops", [])
        if not isinstance(crops, list): crops = []
        action, crop_id = clean_text(data.get("action"), 30).lower(), clean_text(data.get("cropId"), 100)
        if action == "add":
            if len(crops) >= MAX_CROPS_PER_SELLER: return response_error("Maximum 50 crops are allowed", 400)
            crops.append(sanitize_crop(data, len(crops)))
        elif action in ("edit", "update"):
            target = next((c for c in crops if c.get("cropId") == crop_id), None)
            if target is None: return response_error("Crop not found", 404)
            for key, limit in (("cropName",100),("category",100),("variety",100),("bananaType",50),("photoUrl",2048),("videoUrl",2048)):
                if key in data: target[key] = clean_text(data[key], limit)
            if "quantity" in data:
                n = positive_number(data["quantity"])
                if n is None: return response_error("Invalid crop quantity", 400)
                target["quantity"] = n
            if "pricePerKg" in data:
                n = positive_number(data["pricePerKg"])
                if n is None: return response_error("Invalid crop price", 400)
                target["pricePerKg"] = n
            if not target.get("cropName") or not target.get("category"): return response_error("Crop name and category are required", 400)
            if not valid_https_url(target.get("photoUrl", "")) or not valid_https_url(target.get("videoUrl", "")): return response_error("Media URLs must use HTTPS", 400)
        elif action in ("pause", "resume"):
            target = next((c for c in crops if c.get("cropId") == crop_id), None)
            if target is None: return response_error("Crop not found", 404)
            target["status"] = "paused" if action == "pause" else "active"
        elif action == "delete":
            updated = [c for c in crops if c.get("cropId") != crop_id]
            if len(updated) == len(crops): return response_error("Crop not found", 404)
            if not updated: return response_error("At least one crop must remain", 400)
            crops = updated
        else:
            return response_error("Invalid crop action", 400)
        profile["crops"] = crops; profile["updatedAt"] = timestamp()
        seller_ref.update({"sellerProfile": profile, "updatedAt": timestamp()})
        return jsonify({"success": True, "message": "Crop details updated successfully", "crops": crops})
    except Exception:
        app.logger.exception("Crop management failed")
        return response_error("Unable to update crop details", 500)

# ---------------- Orders and payments ----------------
@app.get("/api/seller/orders")
def seller_orders():
    try:
        seller, _, err = authenticate_seller(seller_query_data())
        if err: return err
        result = seller_orders_for(seller.get("mobile"))
        status = clean_text(request.args.get("status"), 30).lower()
        if status: result = [o for o in result if str(o.get("status", "")).lower() == status]
        return jsonify({"success": True, "orders": result, "total": len(result)})
    except Exception:
        app.logger.exception("Seller orders failed")
        return response_error("Unable to load seller orders", 500)


@app.post("/api/seller/orders/status")
def update_seller_order_status():
    try:
        data = body(); seller, _, err = authenticate_seller(data)
        if err: return err
        order_id, status = clean_text(data.get("orderId"), 150), clean_text(data.get("status"), 50).lower()
        if status not in {"confirmed", "preparing", "ready_for_pickup", "completed"}: return response_error("Invalid order status", 400)
        order_ref = orders_ref().child(order_id); order = order_ref.get()
        if not isinstance(order, dict): return response_error("Order not found", 404)
        if str(order.get("sellerMobile", "")) != str(seller.get("mobile", "")): return response_error("You cannot update this order", 403)
        transitions = {"pending": ["confirmed"], "confirmed": ["preparing"], "preparing": ["ready_for_pickup"], "ready_for_pickup": ["completed"]}
        if status not in transitions.get(str(order.get("status", "")).lower(), []): return response_error("This order status change is not allowed", 400)
        order_ref.update({"status": status, "sellerUpdatedAt": timestamp()})
        return jsonify({"success": True, "message": "Order status updated", "orderId": order_id, "status": status})
    except Exception:
        app.logger.exception("Order status update failed")
        return response_error("Unable to update order", 500)


@app.get("/api/seller/payments")
def seller_payments():
    try:
        seller, _, err = authenticate_seller(seller_query_data())
        if err: return err
        raw = payments_ref().get() or {}; result = []
        if isinstance(raw, dict):
            for payment_id, payment in raw.items():
                if isinstance(payment, dict) and str(payment.get("sellerMobile", "")) == str(seller.get("mobile", "")):
                    item = dict(payment); item["paymentId"] = payment_id; result.append(item)
        total = sum(float(p.get("amount", 0) or 0) for p in result if str(p.get("status", "")).lower() == "paid")
        return jsonify({"success": True, "payments": result, "totalPayments": len(result), "totalPaid": total})
    except Exception:
        app.logger.exception("Seller payments failed")
        return response_error("Unable to load payment history", 500)

# ---------------- Encrypted bank / UPI ----------------
@app.get("/api/seller/bank")
def get_seller_bank():
    try:
        seller, _, err = authenticate_seller(seller_query_data())
        if err: return err
        bank = ((seller.get("sellerProfile") or {}).get("bankDetails") or {})
        last4 = bank.get("accountLast4", "")
        if not last4 and bank.get("accountNumber"):
            last4 = str(bank.get("accountNumber"))[-4:]  # legacy plaintext records: never returned in full
        safe = {"accountHolder": bank.get("accountHolder", ""), "accountNumber": ("XXXXXX" + str(last4)) if last4 else "", "accountLast4": last4, "ifsc": bank.get("ifsc", ""), "upiId": bank.get("upiId", ""), "updatedAt": bank.get("updatedAt")}
        return jsonify({"success": True, "bankDetails": safe})
    except Exception:
        app.logger.exception("Get bank details failed")
        return response_error("Unable to load bank details", 500)


@app.post("/api/seller/bank")
def save_seller_bank():
    try:
        data = body(); seller, seller_ref, err = authenticate_seller(data)
        if err: return err
        holder = clean_text(data.get("accountHolder"), 100)
        number = re.sub(r"\s", "", str(data.get("accountNumber") or ""))
        ifsc = clean_text(data.get("ifsc"), 20).upper()
        upi = clean_text(data.get("upiId"), 100)
        if not holder: return response_error("Account holder name is required", 400)
        if not re.fullmatch(r"\d{9,18}", number): return response_error("Enter a valid bank account number", 400)
        if not re.fullmatch(r"[A-Z]{4}0[A-Z0-9]{6}", ifsc): return response_error("Enter a valid IFSC code", 400)
        if upi and not re.fullmatch(r"[A-Za-z0-9._-]{2,256}@[A-Za-z]{2,64}", upi): return response_error("Enter a valid UPI ID", 400)
        cipher = bank_cipher()
        encrypted = cipher.encrypt(number.encode("utf-8")).decode("ascii")
        profile = seller.get("sellerProfile") or {}
        profile["bankDetails"] = {"accountHolder": holder, "accountNumberEncrypted": encrypted, "accountLast4": number[-4:], "ifsc": ifsc, "upiId": upi, "updatedAt": timestamp()}
        seller_ref.update({"sellerProfile": profile, "updatedAt": timestamp()})
        return jsonify({"success": True, "message": "Bank details saved securely", "bankDetails": {"accountHolder": holder, "accountNumber": "XXXXXX" + number[-4:], "accountLast4": number[-4:], "ifsc": ifsc, "upiId": upi}})
    except RuntimeError as exc:
        return response_error(str(exc), 503)
    except Exception:
        app.logger.exception("Save bank details failed")
        return response_error("Unable to save bank details", 500)

# ---------------- Password reset ----------------
@app.post("/api/reset-password")
def reset_password():
    try:
        data = body()
        if data is None: return response_error("Invalid request", 400)
        mobile, otp, password = normalize_mobile(data.get("mobile")), data.get("otp"), data.get("password")
        if not mobile: return response_error("Invalid mobile number", 400)
        if not isinstance(otp, str) or not re.fullmatch(r"\d{6}", otp): return response_error("Enter a valid 6-digit OTP", 400)
        if not isinstance(password, str) or not 8 <= len(password) <= 128: return response_error("Password must contain 8 to 128 characters", 400)
        expected = os.environ.get("AANVORA_TEST_OTP")
        if not expected: return response_error("Password reset OTP service is not configured", 503)
        if not hmac.compare_digest(otp, expected): return response_error("Invalid OTP", 400)
        account, account_ref, kind = find_account(mobile)
        if kind == "duplicate": return response_error("Account records need support verification", 409)
        if not isinstance(account, dict) or account_ref is None: return response_error("AANVORA account not found", 404)
        salt = secrets.token_hex(16)
        account_ref.update({"passwordSalt": salt, "passwordHash": hash_password(password, salt), "updatedAt": timestamp()})
        return jsonify({"success": True, "message": "Password reset successfully", "accountType": kind})
    except Exception:
        app.logger.exception("Password reset failed")
        return response_error("Password reset failed", 500)

@app.errorhandler(413)
def too_large(_error): return response_error("Request too large. Upload media to Firebase Storage and send only URLs.", 413)

@app.errorhandler(404)
def not_found(_error): return response_error("API endpoint not found", 404)

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=False)
