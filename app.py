
import os
import sys
import sqlite3
import secrets
from functools import wraps
from urllib.parse import urlparse, urljoin

from flask import (
    Flask,
    render_template,
    request,
    redirect,
    url_for,
    flash,
    jsonify,
    session,
    abort
)

from flask_login import (
    LoginManager,
    UserMixin,
    login_user,
    logout_user,
    login_required,
    current_user
)

from werkzeug.security import (
    generate_password_hash,
    check_password_hash
)

from data_base.data_base_tables import (
    create_database,
    create_users_table,
    get_connection
)



# ============================================================
# FLASK APPLICATION CONFIGURATION
# ============================================================

if getattr(sys, "frozen", False):
    BASE_DIR = os.path.dirname(sys.executable)
    TEMPLATE_DIR = os.path.join(sys._MEIPASS, "templates")
else:
    BASE_DIR = os.path.dirname(os.path.abspath(__file__))
    TEMPLATE_DIR = os.path.join(BASE_DIR, "templates")

app = Flask(
    __name__,
    template_folder=TEMPLATE_DIR
)

# Persistent SECRET KEY
SECRET_KEY_FILE = os.path.join(BASE_DIR, "secret_key.txt")

SECRET_KEY = os.environ.get("SECRET_KEY")

if not SECRET_KEY:

    if os.path.exists(SECRET_KEY_FILE):

        with open(SECRET_KEY_FILE, "r") as file:
            SECRET_KEY = file.read().strip()

    else:

        SECRET_KEY = secrets.token_hex(32)

        with open(SECRET_KEY_FILE, "w") as file:
            file.write(SECRET_KEY)

app.config["SECRET_KEY"] = SECRET_KEY
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

app.config["SESSION_COOKIE_SECURE"] = (
    os.environ.get("FLASK_HTTPS", "0") == "1"
)


# ============================================================
# FLASK LOGIN CONFIGURATION
# ============================================================

login_manager = LoginManager()

login_manager.init_app(app)

login_manager.login_view = "login"

login_manager.login_message = "Please log in to access this page."
login_manager.login_message_category = "error"


# ============================================================
# USER MODEL
# ============================================================


class User(UserMixin):

    def __init__(self, user_id, username, role, is_active=True):

        self.id = str(user_id)
        self.username = username
        self.role = role
        self._is_active = bool(is_active)

    @property
    def is_active(self):
        return self._is_active



@login_manager.user_loader
def load_user(user_id):

    conn = get_connection()

    try:

        row = conn.execute("""
            SELECT
                id,
                username,
                role,
                is_active
            FROM users
            WHERE id = ?
        """, (user_id,)).fetchone()

    finally:
        conn.close()

    if row is None:
        return None

    return User(
        user_id=row[0],
        username=row[1],
        role=row[2],
        is_active=row[3]
    )


# ============================================================
# LOGIN REQUIRED HANDLER
# ============================================================

@login_manager.unauthorized_handler
def unauthorized():

    # AJAX/API requests receive JSON instead of a login HTML page.
    if request.path.startswith("/api/"):
        return jsonify({
            "success": False,
            "message": "Please log in to access this resource."
        }), 401

    return redirect(
        url_for("login", next=request.url)
    )


# ============================================================
# ADMIN PERMISSION DECORATOR
# ============================================================

def admin_required(function):

    @wraps(function)
    @login_required
    def decorated_function(*args, **kwargs):

        if current_user.role != "admin":

            if (
                request.path.startswith("/api/")
                or request.is_json
                or request.method != "GET"
            ):
                return jsonify({
                    "success": False,
                    "message": "Access denied. Admin permission required."
                }), 403

            abort(403)

        return function(*args, **kwargs)

    return decorated_function


# ============================================================
# SAFE REDIRECT VALIDATION
# ============================================================

def is_safe_url(target):

    if not target:
        return False

    host_url = urlparse(request.host_url)

    redirect_url = urlparse(
        urljoin(request.host_url, target)
    )

    return (
        redirect_url.scheme in ("http", "https")
        and host_url.netloc == redirect_url.netloc
    )


# ============================================================
# DROPDOWN OPTIONS
# ============================================================

WORK_MODES = [
    "Office",
    "WFH"
]

DEPARTMENTS = [
    "Compliance Officer",
    "Principal Officer",
    "IT",
    "Trader"
]

HARDWARE_TYPES = [
    "Desktop",
    "Monitor",
    "Laptop",
    "Keyboard",
    "Mouse",
    "Mic",
    "Server",
    "SFP1G",
    "SFP10G",
    "DAC Cable"
]



CURRENT_STATUSES = [
    "Available"
]


# ============================================================
# DATABASE COLUMN MIGRATION
# ============================================================

def ensure_allocation_columns():

    conn = get_connection()

    try:

        existing_columns = {
            row[1] for row in conn.execute(
                "PRAGMA table_info(assets)"
            ).fetchall()
        }

        required_columns = {
            "employee_name": "TEXT",
            "work_mode": "TEXT",
            "department_location": "TEXT"
        }

        for column, data_type in required_columns.items():

            if column not in existing_columns:

                conn.execute(
                    f"ALTER TABLE assets ADD COLUMN "
                    f"{column} {data_type}"
                )

        conn.commit()

    finally:
        conn.close()


# ============================================================
# LOGIN PAGE
# ============================================================

@app.route("/login", methods=["GET", "POST"])
def login():

    if current_user.is_authenticated:
        return redirect(url_for("home"))

    if request.method == "POST":

        username = request.form.get(
            "username", ""
        ).strip()

        password = request.form.get(
            "password", ""
        )

        if not username or not password:

            flash(
                "Please enter username and password.",
                "error"
            )

            return render_template("login.html")

        conn = get_connection()

        try:

            user_record = conn.execute("""
                SELECT
                    id,
                    username,
                    password_hash,
                    role,
                    is_active
                FROM users
                WHERE username = ?
            """, (username,)).fetchone()

        finally:
            conn.close()

        if (
            user_record is not None
            and user_record[4] == 1
            and check_password_hash(
                user_record[2],
                password
            )
        ):

            user = User(
                user_id=user_record[0],
                username=user_record[1],
                role=user_record[3],
                is_active=user_record[4]
            )

            session.clear()

            login_user(user)

            next_page = request.args.get("next")

            if is_safe_url(next_page):
                return redirect(next_page)

            return redirect(url_for("home"))

        flash(
            "Invalid username or password.",
            "error"
        )

    return render_template("login.html")


# ============================================================
# LOGOUT
# ============================================================

@app.route("/logout", methods=["POST"])
@login_required
def logout():

    logout_user()

    session.clear()

    flash(
        "You have logged out successfully.",
        "success"
    )

    return redirect(url_for("login"))


# ============================================================
# ADMIN - CREATE AND VIEW USER ACCOUNTS
# ============================================================

@app.route("/users", methods=["GET", "POST"])
@admin_required
def manage_users():

    if request.method == "POST":

        username = request.form.get(
            "username", ""
        ).strip()

        password = request.form.get(
            "password", ""
        )

        role = request.form.get(
            "role", "user"
        )

        if not username or not password:

            flash(
                "Username and password are required.",
                "error"
            )

            return redirect(url_for("manage_users"))

        if len(password) <6:

            flash(
                "Password must contain at least 6 characters.",
                "error"
            )

            return redirect(url_for("manage_users"))

        if role not in ("admin", "user"):

            flash(
                "Invalid account role.",
                "error"
            )

            return redirect(url_for("manage_users"))

        password_hash = generate_password_hash(password)

        conn = get_connection()

        try:

            conn.execute("""
                INSERT INTO users (
                    username,
                    password_hash,
                    role
                )
                VALUES (?, ?, ?)
            """, (
                username,
                password_hash,
                role
            ))

            conn.commit()

            flash(
                "User account created successfully.",
                "success"
            )

        except sqlite3.IntegrityError:

            conn.rollback()

            flash(
                "This username already exists.",
                "error"
            )

        except sqlite3.Error:

            conn.rollback()

            flash(
                "Unable to create account due to a database error.",
                "error"
            )

        finally:
            conn.close()

        return redirect(url_for("manage_users"))

    conn = get_connection()

    try:

        users = conn.execute("""
            SELECT
                id,
                username,
                role,
                is_active,
                created_at
            FROM users
            ORDER BY id DESC
        """).fetchall()

    finally:
        conn.close()

    return render_template(
        "users.html",
        users=users
    )


# ============================================================
# HOME PAGE - DASHBOARD
# ADMIN AND USER CAN VIEW
# ============================================================

@app.route("/")
@login_required
def home():

    conn = get_connection()

    try:

        # Hardware-wise stock summary
        stock = conn.execute("""
            SELECT
                hardware_type,
                SUM(
                    CASE
                        WHEN current_status = 'Available'
                        THEN 1 ELSE 0
                    END
                ),
                SUM(
                    CASE
                        WHEN current_status = 'In Use'
                        THEN 1 ELSE 0
                    END
                )
            FROM assets
            GROUP BY hardware_type
            ORDER BY hardware_type
        """).fetchall()

        # Total stock summary
        totals = conn.execute("""
            SELECT
                COUNT(
                    CASE
                        WHEN current_status = 'Available'
                        THEN 1
                    END
                ),
                COUNT(
                    CASE
                        WHEN current_status = 'In Use'
                        THEN 1
                    END
                )
            FROM assets
        """).fetchone()

        # Available assets
        assets = conn.execute("""
            SELECT
                asset_tag,
                hardware_type,
                brand,
                model_name,
                serial_number,
                service_tag,
                processor,
                operating_system,
                ram,
                hard_disk_storage,
                ip_address,
                current_status
            FROM assets
            WHERE current_status = 'Available'
            ORDER BY asset_tag
        """).fetchall()

        # Fetch Stock
        work_mode_stock = conn.execute("""
            SELECT
                hardware_type,
    
                SUM(
                    CASE
                        WHEN LOWER(TRIM(work_mode)) = 'office'
                        THEN 1 ELSE 0
                    END
                ) AS office_count,
    
                SUM(
                    CASE
                        WHEN LOWER(TRIM(work_mode)) = 'wfh'
                        THEN 1 ELSE 0
                    END
                ) AS wfh_count
    
            FROM assets
    
            WHERE current_status = 'In Use'
    
            GROUP BY hardware_type
    
            ORDER BY hardware_type
        """).fetchall()

    finally:
        conn.close()


  

    return render_template(
        "home.html",
        stock=stock,
        available_total=totals[0],
        in_use_total=totals[1],
        assets=assets,
        hardware_types=HARDWARE_TYPES,
        current_statuses=CURRENT_STATUSES,
        work_mode_stock=work_mode_stock
    )


# ============================================================
# API - INVENTORY SEARCH OPTIONS
# ADMIN AND USER CAN VIEW
# ============================================================

@app.route("/api/inventory-options", methods=["GET"])
@login_required
def inventory_options():

    field = request.args.get(
        "field", "asset_tag"
    )

    allowed_fields = {
        "asset_tag",
        "employee_name"
    }

    if field not in allowed_fields:

        return jsonify({
            "options": []
        }), 400

    conn = get_connection()

    try:

        rows = conn.execute(f"""
            SELECT DISTINCT {field}
            FROM assets
            WHERE {field} IS NOT NULL
              AND TRIM({field}) != ''
            ORDER BY {field}
        """).fetchall()

    finally:
        conn.close()

    return jsonify({
        "options": [row[0] for row in rows]
    })


# ============================================================
# API - INVENTORY SEARCH RECORDS
# ADMIN AND USER CAN VIEW
# ============================================================

@app.route("/api/inventory-records", methods=["GET"])
@login_required
def inventory_records():

    field = request.args.get(
        "field", ""
    )

    value = request.args.get(
        "value", ""
    ).strip()

    show_all = request.args.get(
        "show_all", "false"
    ).lower() == "true"

    allowed_fields = {
        "asset_tag",
        "employee_name"
    }

    if not show_all and field not in allowed_fields:

        return jsonify({
            "records": []
        }), 400

    columns = [
        "asset_tag",
        "hardware_type",
        "brand",
        "model_name",
        "serial_number",
        "service_tag",
        "processor",
        "operating_system",
        "ram",
        "hard_disk_storage",
        "ip_address",
        "current_status",
        "invoice_number",
        "employee_name",
        "work_mode",
        "department_location",
        "exchange_name"
    ]

    conn = get_connection()

    try:

        if show_all:

            rows = conn.execute("""
                SELECT
                    asset_tag,
                    hardware_type,
                    brand,
                    model_name,
                    serial_number,
                    service_tag,
                    processor,
                    operating_system,
                    ram,
                    hard_disk_storage,
                    ip_address,
                    current_status,
                    invoice_number,
                    employee_name,
                    work_mode,
                    department_location,
                    exchange_name
                FROM assets
                ORDER BY asset_tag
            """).fetchall()

        else:

            if not value:

                return jsonify({
                    "records": []
                })

            rows = conn.execute(f"""
                SELECT
                    asset_tag,
                    hardware_type,
                    brand,
                    model_name,
                    serial_number,
                    service_tag,
                    processor,
                    operating_system,
                    ram,
                    hard_disk_storage,
                    ip_address,
                    current_status,
                    invoice_number,
                    employee_name,
                    work_mode,
                    department_location,
                    exchange_name
                FROM assets
                WHERE {field} = ?
                ORDER BY asset_tag
            """, (value,)).fetchall()

    finally:
        conn.close()

    return jsonify({
        "columns": columns,
        "records": [
            dict(zip(columns, row))
            for row in rows
        ]
    })


# ============================================================
# ADD ASSET
# ADMIN ONLY
# ============================================================

@app.route("/inventory", methods=["POST"])
@admin_required
def index():

    asset_tag = request.form.get(
        "asset_tag", ""
    ).strip()

    serial_number = request.form.get(
        "serial_number", ""
    ).strip()

    if not asset_tag:

        return jsonify({
            "success": False,
            "message": "Asset Tag is required."
        }), 400

    serial_number = (
        serial_number if serial_number else None
    )

    data = (
        asset_tag,
        request.form.get("hardware_type", "").strip(),
        request.form.get("brand", "").strip(),
        request.form.get("model_name", "").strip(),
        serial_number,
        request.form.get("service_tag", "").strip(),
        request.form.get("processor", "").strip(),
        request.form.get("operating_system", "").strip(),
        request.form.get("ram", "").strip(),
        request.form.get("hard_disk_storage", "").strip(),
        request.form.get("ip_address", "").strip(),
        request.form.get("current_status", "").strip(),
        request.form.get("invoice_number", "").strip()
    )

    conn = None

    try:

        conn = get_connection()

        conn.execute("""
            INSERT INTO assets (
                asset_tag,
                hardware_type,
                brand,
                model_name,
                serial_number,
                service_tag,
                processor,
                operating_system,
                ram,
                hard_disk_storage,
                ip_address,
                current_status,
                invoice_number
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, data)

        conn.commit()

        return jsonify({
            "success": True,
            "message": "Asset added successfully!"
        })

    except sqlite3.IntegrityError as e:

        if "assets.asset_tag" in str(e):
            message = "This Asset Tag already exists!"

        elif "assets.serial_number" in str(e):
            message = "This Serial Number already exists!"

        else:
            message = "Duplicate record or database constraint error."

        return jsonify({
            "success": False,
            "message": message
        }), 400

    except sqlite3.Error:

        return jsonify({
            "success": False,
            "message": "Database error while adding asset."
        }), 500

    finally:

        if conn:
            conn.close()


# ============================================================
# AJAX - CHECK ASSET TAG DUPLICATE
# ADMIN ONLY
# ============================================================

@app.route("/check-asset-tag", methods=["GET"])
@admin_required
def check_asset_tag():

    asset_tag = request.args.get(
        "asset_tag", ""
    ).strip()

    if not asset_tag:

        return jsonify({
            "exists": False,
            "message": ""
        })

    conn = get_connection()

    try:

        result = conn.execute("""
            SELECT 1
            FROM assets
            WHERE asset_tag = ?
            LIMIT 1
        """, (asset_tag,)).fetchone()

    finally:
        conn.close()

    if result:

        return jsonify({
            "exists": True,
            "message": "This Asset Tag already exists!"
        })

    return jsonify({
        "exists": False,
        "message": "Asset Tag is available!"
    })


# ============================================================
# ALLOT SYSTEM PAGE
# ADMIN ONLY
# ============================================================


@app.route("/allocate", methods=["GET", "POST"])
@admin_required
def allocate():

    if request.method == "POST":

        hardware_type = request.form.get(
            "hardware_type", ""
        ).strip()

        asset_tag = request.form.get(
            "asset_tag", ""
        ).strip()

        employee_name = request.form.get(
            "employee_name", ""
        ).strip()

        exchange = request.form.get(
            "exchange", ""
        ).strip()

        work_mode = request.form.get(
            "work_mode", ""
        ).strip()

        department = request.form.get(
            "department", ""
        ).strip()

        # Determine allocation type
        is_server = hardware_type.lower() == "server"

        # Server validation
        if is_server:

            employee_name = None

            if not all([
                hardware_type,
                asset_tag,
                exchange,
                work_mode,
                department
            ]):

                flash(
                    "Please select all Server allocation details.",
                    "error"
                )

                return redirect(url_for("allocate"))

            if not exchange:

                flash(
                    "Enter Exchange .",
                    "error"
                )

                return redirect(url_for("allocate"))

        # Other hardware validation
        else:

            exchange = None

            if not all([
                hardware_type,
                asset_tag,
                employee_name,
                work_mode,
                department
            ]):

                flash(
                    "Please fill all allocation details.",
                    "error"
                )

                return redirect(url_for("allocate"))

        # Validate Work Mode
        if work_mode not in WORK_MODES:

            flash(
                "Invalid Work Mode selected.",
                "error"
            )

            return redirect(url_for("allocate"))

        # Validate Department
        if department not in DEPARTMENTS:

            flash(
                "Invalid Department selected.",
                "error"
            )

            return redirect(url_for("allocate"))

        # Validate Hardware Type
        if hardware_type not in HARDWARE_TYPES:

            flash(
                "Invalid Hardware Type selected.",
                "error"
            )

            return redirect(url_for("allocate"))

        conn = get_connection()
        print("exchange name is " , exchange)
        try:

            # Update asset allocation
            result = conn.execute("""
                UPDATE assets

                SET
                    employee_name = ?,
                    work_mode = ?,
                    department_location = ?,
                    current_status = 'In Use',
                    exchange_name = ?

                WHERE
                    asset_tag = ?
                    AND hardware_type = ?
                    AND current_status = 'Available'

            """, (
                employee_name,
                work_mode,
                department,
                exchange,
                asset_tag,
                hardware_type
            ))

            conn.commit()

            if result.rowcount == 1:

                if is_server:

                    flash(
                        f"Server allotted successfully "
                        f"to {exchange}!",
                        "success"
                    )

                else:

                    flash(
                        f"{hardware_type} allotted successfully "
                        f"to {employee_name}!",
                        "success"
                    )

            else:

                flash(
                    "Selected asset is not available or "
                    "has already been allotted.",
                    "error"
                )

        except sqlite3.Error:

            conn.rollback()

            flash(
                "Database error while allotting asset.",
                "error"
            )

        finally:

            conn.close()

        return redirect(url_for("allocate"))

    # Fetch available hardware types
    conn = get_connection()

    try:

        hardware_types = conn.execute("""
            SELECT DISTINCT hardware_type

            FROM assets

            WHERE
                hardware_type IS NOT NULL
                AND TRIM(hardware_type) != ''
                AND current_status = 'Available'

            ORDER BY hardware_type

        """).fetchall()

    finally:

        conn.close()

    return render_template(
        "allocate.html",

        hardware_types=[
            row[0] for row in hardware_types
        ],

        work_modes=WORK_MODES,

        departments=DEPARTMENTS
    )



# ============================================================
# AJAX - GET AVAILABLE ASSET TAGS
# ADMIN ONLY
# ============================================================

@app.route("/get-available-assets", methods=["GET"])
@admin_required
def get_available_assets():

    hardware_type = request.args.get(
        "hardware_type", ""
    ).strip()

    conn = get_connection()

    try:

        assets = conn.execute("""
            SELECT asset_tag
            FROM assets
            WHERE
                hardware_type = ?
                AND current_status = 'Available'
            ORDER BY asset_tag
        """, (hardware_type,)).fetchall()

    finally:
        conn.close()

    return jsonify({
        "assets": [row[0] for row in assets]
    })


# ============================================================
# RETURN ASSET TO AVAILABLE STOCK
# ADMIN ONLY
# ============================================================

@app.route("/return-asset/<asset_tag>", methods=["POST"])
@admin_required
def return_asset(asset_tag):

    conn = None

    try:

        conn = get_connection()

        cursor = conn.execute("""
            UPDATE assets
            SET
                current_status = 'Available',
                employee_name = NULL,
                work_mode = NULL,
                department_location = NULL,
                exchange_name = NULL
            WHERE
                asset_tag = ?
                AND current_status = 'In Use'
        """, (asset_tag,))

        conn.commit()

        if cursor.rowcount == 0:

            return jsonify({
                "success": False,
                "message": "Asset not found or is not currently In Use."
            }), 400

        return jsonify({
            "success": True,
            "message": "Asset successfully returned to Available stock."
        })

    except sqlite3.Error:

        return jsonify({
            "success": False,
            "message": "Database error while returning asset."
        }), 500

    finally:

        if conn:
            conn.close()


# ============================================================
# DELETE ASSET
# ADMIN ONLY
# ============================================================

@app.route("/delete-asset/<asset_tag>", methods=["POST"])
@admin_required
def delete_asset(asset_tag):

    conn = None

    try:

        conn = get_connection()

        cursor = conn.execute("""
            DELETE FROM assets
            WHERE asset_tag = ?
        """, (asset_tag,))

        conn.commit()

        if cursor.rowcount == 0:

            return jsonify({
                "success": False,
                "message": "Asset not found."
            }), 404

        return jsonify({
            "success": True,
            "message": "Asset deleted successfully."
        })

    except sqlite3.Error:

        return jsonify({
            "success": False,
            "message": "Database error while deleting asset."
        }), 500

    finally:

        if conn:
            conn.close()

@app.route("/users", methods=["GET", "POST"])
@admin_required
def users():

    if request.method == "POST":
        # Keep your existing account creation code here.
        ...

    conn = get_connection()

    users = conn.execute("""
        SELECT id, username, role, is_active, created_at
        FROM users
        ORDER BY id DESC
    """).fetchall()

    conn.close()

    return render_template("users.html", users=users)

# User Delete Button

@app.route("/delete-user/<int:user_id>", methods=["POST"])
@admin_required
def delete_user(user_id):

    # Prevent Admin from deleting their own account
    if str(current_user.id) == str(user_id):
        flash("You cannot delete your own account.", "danger")
        return redirect(url_for("users"))

    conn = get_connection()

    try:
        user = conn.execute("""
            SELECT id, username, role, is_active
            FROM users
            WHERE id = ?
        """, (user_id,)).fetchone()

        if user is None:
            flash("User not found.", "danger")
            return redirect(url_for("users"))

        # Prevent deleting the last active Admin
        if user["role"] == "admin" and user["is_active"]:
            admin_count = conn.execute("""
                SELECT COUNT(*)
                FROM users
                WHERE role = 'admin' AND is_active = 1
            """).fetchone()[0]

            if admin_count <= 1:
                flash("You cannot delete the last active Admin.", "danger")
                return redirect(url_for("users"))

        conn.execute(
            "DELETE FROM users WHERE id = ?",
            (user_id,)
        )

        conn.commit()

        flash(
            f"User '{user['username']}' deleted successfully.",
            "success"
        )

    except sqlite3.Error:
        conn.rollback()
        flash("Unable to delete user.", "danger")

    finally:
        conn.close()

    return redirect(url_for("users"))

## Updated inventory field value
@app.route("/api/update-inventory-field", methods=["POST"])
@admin_required
def update_inventory_field():

    data = request.get_json(silent=True) or {}

    asset_tag = str(data.get("asset_tag", "")).strip()
    field = str(data.get("field", "")).strip()
    new_value = data.get("value", "")

    # Asset Tag must never be editable
    allowed_fields = {
        "hardware_type",
        "brand",
        "model_name",
        "serial_number",
        "service_tag",
        "processor",
        "operating_system",
        "ram",
        "hard_disk_storage",
        "ip_address",
        "current_status",
        "invoice_number",
        "employee_name",
        "work_mode",
        "department_location",
        "exchange_name"
    }

    if not asset_tag:
        return jsonify({
            "success": False,
            "message": "Asset Tag is required."
        }), 400

    if field not in allowed_fields:
        return jsonify({
            "success": False,
            "message": "This field cannot be edited."
        }), 400

    if new_value is None:
        new_value = ""

    new_value = str(new_value).strip()

    conn = get_connection()

    try:

        existing = conn.execute("""
            SELECT asset_tag
            FROM assets
            WHERE asset_tag = ?
        """, (asset_tag,)).fetchone()

        if existing is None:
            return jsonify({
                "success": False,
                "message": "Asset not found."
            }), 404

        conn.execute(
            f"""
            UPDATE assets
            SET {field} = ?
            WHERE asset_tag = ?
            """,
            (new_value, asset_tag)
        )

        conn.commit()

        return jsonify({
            "success": True,
            "message": "Record updated successfully.",
            "value": new_value
        })

    except sqlite3.Error as e:

        conn.rollback()

        return jsonify({
            "success": False,
            "message": str(e)
        }), 500

    finally:
        conn.close()

# ============================================================
# APPLICATION STARTUP
# ============================================================

if __name__ == "__main__":

    # Existing assets database
    create_database()

    # Create users table without affecting assets
    create_users_table()

    # Add missing allocation columns if required
    ensure_allocation_columns()

    app.run(
        host="0.0.0.0",
        port=5000,
        debug=False
    )
