import math, os, re, secrets, sqlite3
from datetime import date, timedelta
from flask import Flask, abort, flash, redirect, render_template, request, session, url_for
from markupsafe import Markup
from werkzeug.security import check_password_hash, generate_password_hash

app = Flask(__name__)
app.secret_key = os.urandom(32)
DB = os.path.join(app.root_path, "db.sqlite")
CATS = {"income": ["Salary", "Business", "Freelance", "Investment", "Gift", "Others"],
        "expense": ["Food", "Shopping", "Education", "Travel", "Bills", "Healthcare", "Entertainment", "Others"]}

def q(sql, args=(), one=False):
    con = sqlite3.connect(DB)
    con.row_factory = sqlite3.Row
    try:
        with con:
            cur = con.execute(sql, args)
            return cur.fetchone() if one else cur.fetchall()
    finally:
        con.close()

def init_db():
    if os.path.exists(DB):
        os.remove(DB)
    con = sqlite3.connect(DB)
    con.executescript("""
    CREATE TABLE users(id INTEGER PRIMARY KEY, name TEXT, email TEXT UNIQUE, phone TEXT, password TEXT);
    CREATE TABLE tx(id INTEGER PRIMARY KEY, user_id INTEGER, type TEXT, amount REAL, category TEXT,
                    title TEXT, date TEXT, note TEXT);
    CREATE TABLE budgets(id INTEGER PRIMARY KEY, user_id INTEGER, month TEXT, category TEXT, amount REAL,
                    UNIQUE(user_id, month, category));
    CREATE TABLE goals(id INTEGER PRIMARY KEY, user_id INTEGER, name TEXT, target REAL, saved REAL DEFAULT 0);
    """)
    con.close()

init_db()

class Invalid(Exception):
    pass

def text(key, required=True):
    value = request.form.get(key, "").strip()
    if required and not value:
        raise Invalid(f"{key.title()} is required.")
    return value

def number(key, signed=False):
    try:
        n = round(float(request.form.get(key, "")), 2)
    except ValueError:
        raise Invalid("Enter a valid amount.")
    if not math.isfinite(n) or n == 0 or (n < 0 and not signed):
        raise Invalid("Enter a valid amount.")
    return n

def valid_date(value):
    try:
        return date.fromisoformat(value).isoformat()
    except ValueError:
        raise Invalid("Enter a valid date.")

def contact():
    name, email, phone = text("name"), text("email").lower(), text("phone")
    if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
        raise Invalid("Enter a valid email.")
    if not re.fullmatch(r"\+?\d{10,15}", phone):
        raise Invalid("Phone must have 10 to 15 digits.")
    return name, email, phone

def new_password(key):
    value = request.form.get(key, "")
    if len(value) < 8:
        raise Invalid("Password must be at least 8 characters.")
    return generate_password_hash(value)

@app.errorhandler(Invalid)
def invalid(error):
    flash(str(error), "danger")
    return redirect(request.url)

@app.before_request
def guard():
    if request.method == "POST" and request.form.get("csrf") != session.get("csrf"):
        flash("Form expired. Please try again.", "warning")
        return redirect(url_for("home"))
    if "uid" not in session and request.endpoint not in ("home", "login", "register", "static"):
        return redirect(url_for("login"))

def csrf():
    token = session.setdefault("csrf", secrets.token_hex(16))
    return Markup(f'<input type="hidden" name="csrf" value="{token}">')

@app.context_processor
def helpers():
    return {"csrf": csrf, "cats": CATS, "today": date.today().isoformat()}

@app.template_filter("money")
def money(value):
    return f"₹{value or 0:,.2f}"

def totals():
    uid = session["uid"]
    sums = dict(q("SELECT type, SUM(amount) FROM tx WHERE user_id=? GROUP BY type", (uid,)))
    saved = q("SELECT COALESCE(SUM(saved),0) FROM goals WHERE user_id=?", (uid,), True)[0]
    income, expense = sums.get("income", 0), sums.get("expense", 0)
    return {"income": income, "expense": expense, "savings": saved,
            "balance": round(income - expense - saved, 2)}

def budget_status(month):
    uid = session["uid"]
    spent = dict(q("SELECT category, SUM(amount) FROM tx WHERE user_id=? AND type='expense' "
                   "AND substr(date,1,7)=? GROUP BY category", (uid, month)))
    rows, overall, category_sum = [], None, 0
    for b in q("SELECT * FROM budgets WHERE user_id=? AND month=?", (uid, month)):
        used = sum(spent.values()) if b["category"] == "Overall" else spent.get(b["category"], 0)
        pct = round(used / b["amount"] * 100, 1)
        rows.append({**dict(b), "used": used, "left": b["amount"] - used, "pct": pct,
                     "color": "danger" if pct >= 100 else "warning" if pct >= 80 else "success"})
        if b["category"] == "Overall":
            overall = b["amount"]
        else:
            category_sum += b["amount"]
    limit, total = overall or category_sum, sum(spent.values())
    return {"rows": rows, "limit": limit, "spent": total, "left": limit - total,
            "pct": round(total / limit * 100, 1) if limit else 0}

@app.route("/")
def home():
    return render_template("index.html")

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        name, email, phone = contact()
        hashed = new_password("password")
        if request.form.get("password") != request.form.get("confirm"):
            raise Invalid("Passwords do not match.")
        try:
            q("INSERT INTO users(name,email,phone,password) VALUES(?,?,?,?)", (name, email, phone, hashed))
        except sqlite3.IntegrityError:
            raise Invalid("Email is already registered.")
        flash("Account created. Please log in.", "success")
        return redirect(url_for("login"))
    return render_template("register.html")

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        user = q("SELECT * FROM users WHERE email=?", (text("email").lower(),), True)
        if not user or not check_password_hash(user["password"], request.form.get("password", "")):
            raise Invalid("Wrong email or password.")
        session.clear()
        session["uid"] = user["id"]
        return redirect(url_for("dashboard"))
    return render_template("login.html")

@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return redirect(url_for("home"))

@app.route("/dashboard")
def dashboard():
    uid = session["uid"]
    months = q("SELECT substr(date,1,7) m, SUM(CASE WHEN type='income' THEN amount ELSE 0 END) i, "
               "SUM(CASE WHEN type='expense' THEN amount ELSE 0 END) e FROM tx WHERE user_id=? "
               "GROUP BY m ORDER BY m DESC LIMIT 6", (uid,))[::-1]
    pie = q("SELECT category, SUM(amount) s FROM tx WHERE user_id=? AND type='expense' GROUP BY category", (uid,))
    goals = q("SELECT * FROM goals WHERE user_id=?", (uid,))
    recent = q("SELECT * FROM tx WHERE user_id=? ORDER BY date DESC, id DESC LIMIT 5", (uid,))
    return render_template("dashboard.html", t=totals(), b=budget_status(date.today().isoformat()[:7]),
        recent=recent,
        months=[r["m"] for r in months], inc=[r["i"] for r in months], exp=[r["e"] for r in months],
        labels=[r["category"] for r in pie], values=[r["s"] for r in pie],
        goals=[g["name"] for g in goals], saved=[g["saved"] for g in goals],
        remaining=[max(g["target"] - g["saved"], 0) for g in goals])

def transaction_form(kind, tx=None):
    if request.method == "POST":
        category = text("category")
        if category not in CATS[kind]:
            raise Invalid("Choose a valid category.")
        data = (number("amount"), category, text("title"), valid_date(text("date")), text("note", False))
        if tx:
            q("UPDATE tx SET amount=?,category=?,title=?,date=?,note=? WHERE id=? AND user_id=?",
              data + (tx["id"], session["uid"]))
        else:
            q("INSERT INTO tx(amount,category,title,date,note,type,user_id) VALUES(?,?,?,?,?,?,?)",
              data + (kind, session["uid"]))
        flash(f"{kind.title()} saved.", "success")
        return redirect(url_for("transactions"))
    return render_template(f"add_{kind}.html", tx=tx)

@app.route("/income/add", methods=["GET", "POST"])
def add_income():
    return transaction_form("income")

@app.route("/expense/add", methods=["GET", "POST"])
def add_expense():
    return transaction_form("expense")

@app.route("/transactions/<int:id>/edit", methods=["GET", "POST"])
def edit(id):
    tx = q("SELECT * FROM tx WHERE id=? AND user_id=?", (id, session["uid"]), True) or abort(404)
    return transaction_form(tx["type"], tx)

@app.route("/transactions/<int:id>/delete", methods=["POST"])
def delete(id):
    q("DELETE FROM tx WHERE id=? AND user_id=?", (id, session["uid"]))
    flash("Transaction deleted.", "success")
    return redirect(url_for("transactions"))

@app.route("/transactions")
def transactions():
    args = {k: v for k, v in request.args.items() if k != "page" and v}
    where, params = "user_id=?", [session["uid"]]
    for key, clause in (("category", "category=?"), ("type", "type=?"), ("start", "date>=?"), ("end", "date<=?")):
        if key in args:
            where += f" AND {clause}"
            params.append(args[key])
    if "search" in args:
        where += " AND (title LIKE ? OR note LIKE ?)"
        params += [f"%{args['search']}%"] * 2
    count = q(f"SELECT COUNT(*) FROM tx WHERE {where}", params, True)[0]
    pages = max(math.ceil(count / 10), 1)
    page = min(max(request.args.get("page", 1, int), 1), pages)
    rows = q(f"SELECT * FROM tx WHERE {where} ORDER BY date DESC, id DESC LIMIT 10 OFFSET ?",
             params + [(page - 1) * 10])
    return render_template("transactions.html", rows=rows, page=page, pages=pages, args=args,
                           all_cats=sorted(set(CATS["income"] + CATS["expense"])))

@app.route("/budget", methods=["GET", "POST"])
def budget():
    month = request.args.get("month") or date.today().isoformat()[:7]
    valid_date(month + "-01")
    uid = session["uid"]
    if request.method == "POST":
        if "delete" in request.form:
            q("DELETE FROM budgets WHERE id=? AND user_id=?", (request.form["delete"], uid))
        else:
            category = text("category")
            if category not in ["Overall"] + CATS["expense"]:
                raise Invalid("Choose a valid category.")
            q("INSERT OR REPLACE INTO budgets(user_id,month,category,amount) VALUES(?,?,?,?)",
              (uid, month, category, number("amount")))
        flash("Budget updated.", "success")
        return redirect(url_for("budget", month=month))
    return render_template("budget.html", month=month, b=budget_status(month))

@app.route("/savings", methods=["GET", "POST"])
def savings():
    uid = session["uid"]
    if request.method == "POST":
        action, gid = text("action"), request.form.get("id")
        if action == "create":
            q("INSERT INTO goals(user_id,name,target) VALUES(?,?,?)", (uid, text("name"), number("target")))
        elif action == "edit":
            q("UPDATE goals SET name=?,target=? WHERE id=? AND user_id=?",
              (text("name"), number("target"), gid, uid))
        elif action == "add":
            goal = q("SELECT * FROM goals WHERE id=? AND user_id=?", (gid, uid), True) or abort(404)
            amount = number("amount", signed=True)
            if amount > totals()["balance"] or goal["saved"] + amount < 0:
                raise Invalid("Amount exceeds your available balance or saved amount.")
            q("UPDATE goals SET saved=saved+? WHERE id=?", (amount, goal["id"]))
        elif action == "delete":
            q("DELETE FROM goals WHERE id=? AND user_id=?", (gid, uid))
        flash("Savings updated.", "success")
        return redirect(url_for("savings"))
    return render_template("savings.html", goals=q("SELECT * FROM goals WHERE user_id=?", (uid,)))

@app.route("/reports")
def reports():
    period = request.args.get("period", "monthly")
    now = date.today()
    first = {"daily": now, "weekly": now - timedelta(days=6)}.get(period, now.replace(day=1))
    start = valid_date(request.args.get("start") or first.isoformat()) if period != "daily" else now.isoformat()
    end = valid_date(request.args.get("end") or now.isoformat()) if period == "custom" else now.isoformat()
    args = (session["uid"], start, end)
    cond = "user_id=? AND date BETWEEN ? AND ?"
    sums = dict(q(f"SELECT type, SUM(amount) FROM tx WHERE {cond} GROUP BY type", args))
    cats = q(f"SELECT category, SUM(amount) s FROM tx WHERE {cond} AND type='expense' GROUP BY category", args)
    days = q(f"SELECT date, SUM(CASE WHEN type='income' THEN amount ELSE 0 END) i, "
             f"SUM(CASE WHEN type='expense' THEN amount ELSE 0 END) e FROM tx WHERE {cond} "
             "GROUP BY date ORDER BY date", args)
    return render_template("reports.html", period=period, start=start, end=end, rows=cats,
        income=sums.get("income", 0), expense=sums.get("expense", 0),
        labels=[r["category"] for r in cats], values=[r["s"] for r in cats],
        days=[r["date"] for r in days], inc=[r["i"] for r in days], exp=[r["e"] for r in days])

@app.route("/profile", methods=["GET", "POST"])
def profile():
    uid = session["uid"]
    user = q("SELECT * FROM users WHERE id=?", (uid,), True)
    if request.method == "POST":
        if text("action") == "info":
            try:
                q("UPDATE users SET name=?,email=?,phone=? WHERE id=?", contact() + (uid,))
            except sqlite3.IntegrityError:
                raise Invalid("Email is already in use.")
        else:
            if not check_password_hash(user["password"], request.form.get("current", "")):
                raise Invalid("Current password is incorrect.")
            q("UPDATE users SET password=? WHERE id=?", (new_password("new"), uid))
        flash("Profile updated.", "success")
        return redirect(url_for("profile"))
    return render_template("profile.html", user=user)

if __name__ == "__main__":
    app.run()