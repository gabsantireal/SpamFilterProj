from flask import Flask, render_template, request, jsonify
from ml.serve import SpamModel

app = Flask(__name__)

MODEL = SpamModel()

@app.route("/")
def home():
    return render_template("dashboard.html")

@app.route("/login")
def login_page():
    return render_template("login.html")
# ---- APIs ----
@app.get("/api/summary")
def api_summary():
    # dummy numbers so tiles/charts render; replace with real stats later
    return jsonify({
        "emails_scanned": 1200,
        "last_scan": "2025-11-01T12:34:56Z",
        "avg_confidence": 0.87,
        "spam_ratio": 0.43,
        "trend_last7": [120, 150, 130, 160, 140, 170, 180]
    })

@app.post("/api/classify")
def api_classify():
    data = request.get_json(force=True)
    text = data.get("text", "")
    threshold = float(data.get("threshold", 0.5))
    prob = MODEL.predict_proba([text])[0]     # probability of spam
    label = int(prob >= threshold)            # 1=spam, 0=ham
    return jsonify({"prob_spam": prob, "label": label, "threshold": threshold})

if __name__ == "__main__":
    app.run(debug=True)
