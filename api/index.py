from flask import Flask, request, jsonify

app = Flask(__name__)


@app.route("/", methods=["GET"])
def home():
    return jsonify({
        "success": True,
        "message": "AANVORA Backend is running",
        "service": "AANVORA"
    })


@app.route("/api/health", methods=["GET"])
def health():
    return jsonify({
        "success": True,
        "message": "Backend is healthy"
    })


@app.route("/api/test", methods=["GET"])
def test():
    return jsonify({
        "success": True,
        "message": "AANVORA API working"
    })


if __name__ == "__main__":
    app.run()