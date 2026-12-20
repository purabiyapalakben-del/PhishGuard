
from flask import (
    Flask, render_template, request,
    redirect, url_for, session, flash
)
from functools import wraps
import sqlite3

from detector import detect_phishing
from domain_checker import check_domain_security

from database.db import (
    init_db,
    save_scan,
    get_history,
    get_stats,
    create_user,
    get_user_by_login,
    get_user_by_id,
    verify_password
)

app = Flask(__name__)

# Change this key before public deployment
app.secret_key = "change-this-to-a-private-secret-key"

init_db()


# LOGIN REQUIRED
def login_required(func):
    @wraps(func)
    def wrapper(*args, **kwargs):
        if "user_id" not in session:
            flash("Please login first.", "error")
            return redirect(url_for("login"))
        return func(*args, **kwargs)
    return wrapper


# HOME
@app.route("/")
def home():
    return render_template("index.html")


# SCANNER PAGE
@app.route("/scanner")
@login_required
def scanner_page():
    return redirect(url_for("home") + "#scanner")


# REGISTER
@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")

        if not username or not email or not password:
            flash("Please fill in all fields.", "error")

        elif password != confirm_password:
            flash("Passwords do not match.", "error")

        elif len(password) < 8:
            flash("Password must contain at least 8 characters.", "error")

        else:
            try:
                user_id = create_user(username, email, password)

                session.clear()
                session["user_id"] = user_id
                session["username"] = username

                flash("Registration successful!", "success")
                return redirect(url_for("dashboard"))

            except sqlite3.IntegrityError:
                flash("Username or email already exists.", "error")

    return render_template("register.html")


# LOGIN
@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        login_value = request.form.get("login", "").strip()
        password = request.form.get("password", "")

        user = get_user_by_login(login_value)

        if verify_password(user, password):
            session.clear()
            session["user_id"] = user["id"]
            session["username"] = user["username"]

            flash("Login successful!", "success")
            return redirect(url_for("dashboard"))

        flash("Invalid username/email or password.", "error")

    return render_template("login.html")


# LOGOUT
@app.route("/logout")
@login_required
def logout():
    session.clear()
    flash("You have been logged out.", "success")
    return redirect(url_for("login"))


# WEBSITE SCANNER
@app.route("/scan", methods=["POST"])
@login_required
def scan():
    url = request.form.get("url", "").strip()

    if not url:
        flash("Please enter a website URL.", "error")
        return redirect(url_for("home"))

    try:
        result = detect_phishing(url)
        save_scan(result, session["user_id"])

        return render_template("result.html", result=result)

    except Exception:
        flash("Unable to scan this URL. Please try again.", "error")
        return redirect(url_for("home"))


# BULK URL SCANNER
@app.route("/bulk-scanner", methods=["GET", "POST"])
@login_required
def bulk_scanner():
    if request.method == "POST":
        raw_urls = request.form.get("urls", "")

        urls = [
            line.strip()
            for line in raw_urls.splitlines()
            if line.strip()
        ]

        if not urls:
            flash("Please enter at least one URL.", "error")
            return redirect(url_for("bulk_scanner"))

        if len(urls) > 20:
            flash("Maximum 20 URLs can be scanned at a time.", "error")
            return redirect(url_for("bulk_scanner"))

        results = []

        for url in urls:
            try:
                result = detect_phishing(url)
                save_scan(result, session["user_id"])
                results.append(result)

            except Exception:
                results.append({
                    "url": url,
                    "result": "Scan Error",
                    "score": 0,
                    "risk": "Unknown",
                    "reasons": [
                        "This URL could not be analyzed."
                    ]
                })

        return render_template(
            "bulk_results.html",
            results=results
        )

    return render_template("bulk_scanner.html")


# DOMAIN AGE AND SSL CHECKER
@app.route("/domain-checker", methods=["GET", "POST"])
@login_required
def domain_checker():
    result = None
    checked_url = ""

    if request.method == "POST":
        checked_url = request.form.get("url", "").strip()

        if not checked_url:
            flash("Please enter a website URL.", "error")
        else:
            try:
                result = check_domain_security(checked_url)

            except Exception:
                flash(
                    "Unable to check this domain. Please try again.",
                    "error"
                )

    return render_template(
        "domain_checker.html",
        result=result,
        checked_url=checked_url
    )


# DASHBOARD
@app.route("/dashboard")
@login_required
def dashboard():
    user_id = session["user_id"]

    stats = get_stats(user_id)
    history = get_history(user_id)

    return render_template(
        "dashboard.html",
        stats=stats,
        history=history
    )


# PROFILE
@app.route("/profile")
@login_required
def profile():
    user = get_user_by_id(session["user_id"])

    return render_template(
        "profile.html",
        user=user
    )


# QR CODE SCANNER
@app.route("/qr-scanner")
@login_required
def qr_scanner():
    return render_template("qr_scanner.html")


# ABOUT
@app.route("/about")
def about():
    return render_template("about.html")


# RUN APPLICATION
if __name__ == "__main__":
    app.run(debug=True)
