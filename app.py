from flask import Flask, render_template, request, redirect, url_for, session, flash, g
import sqlite3
from functools import wraps
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.secret_key = "change_this_secret_key"
DATABASE = "ecommerce.db"


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DATABASE)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(error=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def ensure_column(table_name, column_name, column_type):
    db = get_db()
    columns = db.execute(f"PRAGMA table_info({table_name})").fetchall()
    existing = [col[1] for col in columns]
    if column_name not in existing:
        db.execute(f"ALTER TABLE {table_name} ADD COLUMN {column_name} {column_type}")
        db.commit()


def init_db():
    db = get_db()

    db.execute(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL,
            role TEXT NOT NULL CHECK(role IN ('user', 'shopkeeper', 'admin'))
        )
        """
    )

    db.execute(
        """
        CREATE TABLE IF NOT EXISTS products (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            price REAL NOT NULL,
            description TEXT,
            shopkeeper_id INTEGER,
            status TEXT DEFAULT 'pending',
            quantity INTEGER NOT NULL DEFAULT 0,
            FOREIGN KEY (shopkeeper_id) REFERENCES users(id)
        )
        """
    )

    db.execute(
        """
        CREATE TABLE IF NOT EXISTS orders (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            product_id INTEGER NOT NULL,
            quantity INTEGER NOT NULL,
            FOREIGN KEY (user_id) REFERENCES users(id),
            FOREIGN KEY (product_id) REFERENCES products(id)
        )
        """
    )

    # For older DB files: ensure required columns exist
    ensure_column("products", "shopkeeper_id", "INTEGER")
    ensure_column("products", "status", "TEXT DEFAULT 'pending'")
    ensure_column("products", "quantity", "INTEGER DEFAULT 0")

    # If any old rows have NULL quantity, set to 0
    db.execute("UPDATE products SET quantity = 0 WHERE quantity IS NULL")

    # Default admin account
    admin = db.execute("SELECT id FROM users WHERE username = ?", ("admin",)).fetchone()
    if not admin:
        hashed = generate_password_hash("admin123")
        db.execute(
            "INSERT INTO users (username, password, role) VALUES (?, ?, ?)",
            ("admin", hashed, "admin"),
        )

    db.commit()


def login_required(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        if "user_id" not in session:
            flash("Please login first.", "error")
            return redirect(url_for("login"))
        return f(*args, **kwargs)

    return wrapper


def role_required(*roles):
    def decorator(f):
        @wraps(f)
        def wrapper(*args, **kwargs):
            if "user_id" not in session:
                flash("Please login first.", "error")
                return redirect(url_for("login"))

            if session.get("role") not in roles:
                flash("You are not authorized to access this page.", "error")
                return redirect(url_for("dashboard"))

            return f(*args, **kwargs)

        return wrapper

    return decorator


@app.route("/")
def home():
    return redirect(url_for("dashboard"))


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "").strip()
        role = request.form.get("role", "user").strip()

        if role not in ["user", "shopkeeper"]:
            role = "user"

        if not username or not password:
            flash("Username and password are required.", "error")
            return render_template("auth/register.html")

        db = get_db()
        existing = db.execute("SELECT id FROM users WHERE username = ?", (username,)).fetchone()
        if existing:
            flash("Username already exists.", "error")
            return render_template("auth/register.html")

        hashed_password = generate_password_hash(password)
        db.execute(
            "INSERT INTO users (username, password, role) VALUES (?, ?, ?)",
            (username, hashed_password, role),
        )
        db.commit()

        flash("Registration successful. Please login.", "success")
        return redirect(url_for("login"))

    return render_template("auth/register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "").strip()

        db = get_db()
        user = db.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()

        if user and check_password_hash(user["password"], password):
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            session["role"] = user["role"]

            flash("Login successful.", "success")

            if user["role"] == "admin":
                return redirect(url_for("admin_dashboard"))
            if user["role"] == "shopkeeper":
                return redirect(url_for("shop_dashboard"))
            return redirect(url_for("dashboard"))

        flash("Invalid username or password.", "error")

    return render_template("auth/login.html")


@app.route("/logout")
def logout():
    session.clear()
    flash("Logged out successfully.", "success")
    return redirect(url_for("login"))


@app.route("/dashboard")
@login_required
def dashboard():
    role = session.get("role")

    if role == "admin":
        return redirect(url_for("admin_dashboard"))
    if role == "shopkeeper":
        return redirect(url_for("shop_dashboard"))

    return render_template("user/dashboard.html")


@app.route("/products", methods=["GET", "POST"])
@role_required("user")
def products():
    db = get_db()

    if request.method == "POST":
        product_id = request.form.get("product_id", "").strip()
        quantity = request.form.get("quantity", "1").strip()

        if not product_id.isdigit() or not quantity.isdigit() or int(quantity) <= 0:
            flash("Invalid order details.", "error")
            return redirect(url_for("products"))

        product_id_value = int(product_id)
        order_qty = int(quantity)

        product = db.execute(
            "SELECT id, quantity FROM products WHERE id = ? AND status = ?",
            (product_id_value, "approved"),
        ).fetchone()

        if not product:
            flash("Product not available for order.", "error")
            return redirect(url_for("products"))

        if product["quantity"] <= 0:
            flash("Out of Stock", "error")
            return redirect(url_for("products"))

        if order_qty > product["quantity"]:
            flash("Not enough stock", "error")
            return redirect(url_for("products"))

        stock_update = db.execute(
            """
            UPDATE products
            SET quantity = quantity - ?
            WHERE id = ? AND status = ? AND quantity >= ?
            """,
            (order_qty, product_id_value, "approved", order_qty),
        )

        if stock_update.rowcount == 0:
            flash("Not enough stock", "error")
            return redirect(url_for("products"))

        db.execute(
            "INSERT INTO orders (user_id, product_id, quantity) VALUES (?, ?, ?)",
            (session["user_id"], product_id_value, order_qty),
        )
        db.commit()

        flash("Order placed successfully.", "success")
        return redirect(url_for("my_orders"))

    products_list = db.execute(
        """
        SELECT p.id, p.name, p.price, p.description, p.quantity, u.username AS shopkeeper_name
        FROM products p
        LEFT JOIN users u ON p.shopkeeper_id = u.id
        WHERE p.status = ?
        ORDER BY p.id DESC
        """,
        ("approved",),
    ).fetchall()

    return render_template("user/products.html", products=products_list)


@app.route("/products/add", methods=["GET", "POST"])
@role_required("shopkeeper", "admin")
def add_product():
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        price = request.form.get("price", "").strip()
        description = request.form.get("description", "").strip()
        quantity = request.form.get("quantity", "").strip()

        if not name or not price or not quantity:
            flash("Name, price and quantity are required.", "error")
            return render_template("shop/add_product.html")

        try:
            price_value = float(price)
            if price_value < 0:
                raise ValueError
        except ValueError:
            flash("Price must be a valid positive number.", "error")
            return render_template("shop/add_product.html")

        if not quantity.isdigit() or int(quantity) < 0:
            flash("Quantity must be a valid non-negative whole number.", "error")
            return render_template("shop/add_product.html")

        quantity_value = int(quantity)
        role = session.get("role")

        # Shopkeeper products need admin approval; admin products are approved immediately.
        status_value = "approved" if role == "admin" else "pending"
        shopkeeper_id_value = session["user_id"] if role == "shopkeeper" else None

        db = get_db()
        db.execute(
            """
            INSERT INTO products (name, price, description, shopkeeper_id, status, quantity)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (name, price_value, description, shopkeeper_id_value, status_value, quantity_value),
        )
        db.commit()

        if role == "admin":
            flash("Product added with stock and approved immediately.", "success")
            return redirect(url_for("admin_products"))

        flash("Product added with stock and sent for admin approval.", "success")
        return redirect(url_for("shop_dashboard"))

    return render_template("shop/add_product.html")


@app.route("/my-orders")
@role_required("user")
def my_orders():
    db = get_db()
    orders = db.execute(
        """
        SELECT o.id, o.quantity, p.name AS product_name, p.price
        FROM orders o
        JOIN products p ON o.product_id = p.id
        WHERE o.user_id = ?
        ORDER BY o.id DESC
        """,
        (session["user_id"],),
    ).fetchall()

    return render_template("user/orders.html", orders=orders)


@app.route("/shop/dashboard")
@role_required("shopkeeper")
def shop_dashboard():
    db = get_db()
    shop_products = db.execute(
        """
        SELECT id, name, price, description, status, quantity
        FROM products
        WHERE shopkeeper_id = ?
        ORDER BY id DESC
        """,
        (session["user_id"],),
    ).fetchall()
    return render_template("shop/dashboard.html", products=shop_products)


@app.route("/shop/orders")
@role_required("shopkeeper")
def shop_orders():
    db = get_db()
    orders = db.execute(
        """
        SELECT o.id, o.quantity, p.name AS product_name, p.price, u.username AS buyer_name
        FROM orders o
        JOIN products p ON o.product_id = p.id
        JOIN users u ON o.user_id = u.id
        WHERE p.shopkeeper_id = ?
        ORDER BY o.id DESC
        """,
        (session["user_id"],),
    ).fetchall()

    return render_template("shop/orders.html", orders=orders)


@app.route("/admin")
@role_required("admin")
def admin_dashboard():
    db = get_db()
    user_count = db.execute("SELECT COUNT(*) AS c FROM users WHERE role = ?", ("user",)).fetchone()["c"]
    shop_count = db.execute("SELECT COUNT(*) AS c FROM users WHERE role = ?", ("shopkeeper",)).fetchone()["c"]
    product_count = db.execute("SELECT COUNT(*) AS c FROM products").fetchone()["c"]
    pending_count = db.execute("SELECT COUNT(*) AS c FROM products WHERE status = ?", ("pending",)).fetchone()["c"]

    return render_template(
        "admin/dashboard.html",
        user_count=user_count,
        shop_count=shop_count,
        product_count=product_count,
        pending_count=pending_count,
    )


@app.route("/admin/users")
@role_required("admin")
def admin_users():
    db = get_db()
    users = db.execute(
        "SELECT id, username, role FROM users WHERE role = ? ORDER BY id DESC",
        ("user",),
    ).fetchall()
    return render_template("admin/users.html", users=users)


@app.route("/admin/products", methods=["GET", "POST"])
@role_required("admin")
def admin_products():
    db = get_db()

    if request.method == "POST":
        product_id = request.form.get("product_id", "").strip()
        action = request.form.get("action", "").strip()

        if not product_id.isdigit():
            flash("Invalid product.", "error")
            return redirect(url_for("admin_products"))

        product_id_value = int(product_id)

        if action in ["approved", "rejected"]:
            status_update = db.execute(
                "UPDATE products SET status = ? WHERE id = ? AND status = ?",
                (action, product_id_value, "pending"),
            )
            db.commit()

            if status_update.rowcount == 0:
                flash("This product is already processed by admin.", "error")
            else:
                flash(f"Product status changed to {action}.", "success")

            return redirect(url_for("admin_products"))

        if action == "update_stock":
            stock_value = request.form.get("stock", "").strip()
            if not stock_value.isdigit() or int(stock_value) < 0:
                flash("Stock must be a non-negative whole number.", "error")
                return redirect(url_for("admin_products"))

            db.execute(
                "UPDATE products SET quantity = ? WHERE id = ?",
                (int(stock_value), product_id_value),
            )
            db.commit()
            flash("Stock updated successfully.", "success")
            return redirect(url_for("admin_products"))

        flash("Invalid product action.", "error")
        return redirect(url_for("admin_products"))

    products_list = db.execute(
        """
        SELECT p.id, p.name, p.price, p.description, p.quantity, p.status, u.username AS shopkeeper_name
        FROM products p
        LEFT JOIN users u ON p.shopkeeper_id = u.id
        ORDER BY p.id DESC
        """
    ).fetchall()

    return render_template("admin/products.html", products=products_list)


@app.route("/admin/shops")
@role_required("admin")
def admin_shops():
    db = get_db()
    shops = db.execute(
        "SELECT id, username, role FROM users WHERE role = ? ORDER BY id DESC",
        ("shopkeeper",),
    ).fetchall()
    return render_template("admin/shops.html", shops=shops)


if __name__ == "__main__":
    with app.app_context():
        init_db()
    app.run(debug=True)
