from flask import Flask, render_template, request
from .analyzer import parse_headers
from .dns_checks import check_domain

app = Flask(__name__, template_folder="../templates", static_folder="../static")

@app.get("/")
def index():
    return render_template("index.html")

@app.post("/analyze")
def analyze():
    raw = request.form.get("headers", "")
    try:
        result = parse_headers(raw)
        return render_template("index.html", result=result, raw=raw)
    except Exception as exc:
        return render_template("index.html", error=str(exc), raw=raw), 400

@app.post("/dns-check")
def dns_check():
    domain = request.form.get("domain", "")
    selector = request.form.get("selector", "default")
    try:
        dns_result = check_domain(domain, selector)
        return render_template("index.html", dns_result=dns_result)
    except Exception as exc:
        return render_template("index.html", dns_error=str(exc)), 400

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=True)
