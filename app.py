import os
import sqlite3
import hashlib
import time
from datetime import date

from flask import (
    Flask,
    render_template,
    request,
    redirect,
    url_for,
    flash,
    session,
    send_from_directory,
    abort,
)
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename


BASE_DIR = os.path.abspath(os.path.dirname(__file__))
DATABASE_PATH = os.path.join(BASE_DIR, "educhain.db")
UPLOAD_DIR = os.path.join(BASE_DIR, "static", "certs")


def create_app() -> Flask:
    app = Flask(__name__)
    app.config["SECRET_KEY"] = os.environ.get("EDUCHAIN_SECRET", "dev-secret-change-me")
    app.config["UPLOAD_FOLDER"] = UPLOAD_DIR
    app.config["MAX_CONTENT_LENGTH"] = 16 * 1024 * 1024  # 16 MB

    os.makedirs(app.config["UPLOAD_FOLDER"], exist_ok=True)

    init_db()

    register_routes(app)
    return app


def get_db_connection():
    conn = sqlite3.connect(DATABASE_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_db_connection()
    cur = conn.cursor()
    # users table
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY,
            name TEXT,
            email TEXT UNIQUE,
            password TEXT,
            password_hash TEXT,
            student_id TEXT,
            role TEXT
        );
        """
    )
    # certificates table
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS certificates (
            id INTEGER PRIMARY KEY,
            student_id TEXT,
            name TEXT,
            issued_date TEXT,
            file_path TEXT,
            blockchain_id TEXT
        );
        """
    )
    conn.commit()
    # universities table
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS universities (
            id INTEGER PRIMARY KEY,
            university_id TEXT,
            name TEXT,
            email TEXT,
            phone TEXT,
            address TEXT
        );
        """
    )
    conn.commit()
    # Backward-compatible migration: ensure password_hash column exists
    try:
        cur.execute("PRAGMA table_info(users)")
        cols = [row[1] for row in cur.fetchall()]
        if "password_hash" not in cols:
            cur.execute("ALTER TABLE users ADD COLUMN password_hash TEXT")
            conn.commit()
        if "role" not in cols:
            cur.execute("ALTER TABLE users ADD COLUMN role TEXT")
            conn.commit()
        if "university_id" not in cols:
            cur.execute("ALTER TABLE users ADD COLUMN university_id TEXT")
            conn.commit()
    except Exception:
        pass
    conn.close()


def login_required(fn):
    from functools import wraps

    @wraps(fn)
    def wrapper(*args, **kwargs):
        if "user_id" not in session:
            flash("Please log in to continue.", "warning")
            return redirect(url_for("login"))
        return fn(*args, **kwargs)

    return wrapper


def role_required(allowed_roles):
    """Decorator to require specific roles for access"""
    from functools import wraps
    
    def decorator(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            user_role = session.get("role")
            if user_role not in allowed_roles:
                flash(f"Access denied. Required roles: {', '.join(allowed_roles)}", "danger")
                return redirect(url_for("dashboard"))
            return fn(*args, **kwargs)
        return wrapper
    return decorator


def student_logged_in() -> bool:
    return session.get("role") == "student"


def admin_logged_in() -> bool:
    return session.get("role") == "admin"


def allowed_file(filename: str) -> bool:
    return "." in filename and filename.rsplit(".", 1)[1].lower() == "pdf"


def generate_blockchain_id(student_id: str, certificate_name: str, timestamp: float) -> str:
    base = f"{student_id}{certificate_name}{timestamp}".encode("utf-8")
    return hashlib.sha256(base).hexdigest()


def register_routes(app: Flask) -> None:
    @app.route("/")
    def index():
        if "user_id" in session:
            return redirect(url_for("dashboard"))
        return redirect(url_for("login"))

    @app.route("/register", methods=["GET", "POST"])
    def register():
        abort(404)

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "POST":
            email = request.form.get("email", "").strip().lower()
            password = request.form.get("password", "")

            conn = get_db_connection()
            cur = conn.cursor()
            cur.execute("SELECT * FROM users WHERE email = ?", (email,))
            user = cur.fetchone()
            conn.close()

            # Prefer password_hash if present, fallback to legacy password column
            if user:
                stored_hash = (user["password_hash"] or user["password"]) if ("password_hash" in user.keys() and "password" in user.keys()) else None
            else:
                stored_hash = None

            if user and stored_hash and check_password_hash(stored_hash, password):
                session["user_id"] = user["id"]
                session["student_id"] = user["student_id"]
                session["name"] = user["name"]
                flash("Logged in successfully.", "success")
                return redirect(url_for("dashboard"))
            else:
                flash("Invalid credentials.", "danger")
        return render_template("login.html")

    @app.route("/logout")
    def logout():
        session.clear()
        flash("Logged out.", "info")
        return redirect(url_for("login"))

    @app.route("/dashboard")
    @login_required
    def dashboard():
        student_id = session.get("student_id")
        conn = get_db_connection()
        cur = conn.cursor()
        cur.execute(
            "SELECT * FROM certificates WHERE student_id = ? ORDER BY id DESC",
            (student_id,),
        )
        certs = cur.fetchall()
        conn.close()
        return render_template("dashboard.html", certs=certs)

    @app.route("/add_certificate", methods=["GET", "POST"])
    @login_required
    @role_required(["university", "admin"])
    def add_certificate():
        if request.method == "POST":
            cert_name = request.form.get("name", "").strip()
            file = request.files.get("file")

            if not cert_name or not file:
                flash("Certificate name and PDF file are required.", "danger")
                return render_template("add_certificate.html")

            if not allowed_file(file.filename):
                flash("Only PDF files are allowed.", "danger")
                return render_template("add_certificate.html")

            # Basic mimetype check
            if file.mimetype not in ("application/pdf", "application/x-pdf"):
                flash("Invalid file type.", "danger")
                return render_template("add_certificate.html")

            student_id = session.get("student_id")
            timestamp = time.time()
            blockchain_id = generate_blockchain_id(student_id, cert_name, timestamp)

            safe_name = secure_filename(f"{student_id}_{int(timestamp)}_{file.filename}")
            save_path = os.path.join(UPLOAD_DIR, safe_name)
            file.save(save_path)

            issued_date = date.today().isoformat()

            conn = get_db_connection()
            cur = conn.cursor()
            cur.execute(
                """
                INSERT INTO certificates (student_id, name, issued_date, file_path, blockchain_id)
                VALUES (?, ?, ?, ?, ?)
                """,
                (student_id, cert_name, issued_date, safe_name, blockchain_id),
            )
            conn.commit()
            conn.close()

            flash("Certificate added.", "success")
            return redirect(url_for("dashboard"))

        return render_template("add_certificate.html")

    @app.route("/download/<int:certificate_id>")
    @login_required
    def download(certificate_id: int):
        student_id = session.get("student_id")
        conn = get_db_connection()
        cur = conn.cursor()
        cur.execute(
            "SELECT * FROM certificates WHERE id = ? AND student_id = ?",
            (certificate_id, student_id),
        )
        cert = cur.fetchone()
        conn.close()
        if not cert:
            abort(404)
        filename = cert["file_path"]
        return send_from_directory(UPLOAD_DIR, filename, as_attachment=True)

    @app.route("/verify", methods=["GET", "POST"])
    def verify():
        result = None
        if request.method == "POST":
            blockchain_id = request.form.get("blockchain_id", "").strip()
            if not blockchain_id:
                flash("Blockchain ID is required.", "danger")
            else:
                conn = get_db_connection()
                cur = conn.cursor()
                cur.execute(
                    "SELECT * FROM certificates WHERE blockchain_id = ?",
                    (blockchain_id,),
                )
                cert = cur.fetchone()
                conn.close()
                result = cert
                if not cert:
                    flash("No matching certificate found.", "warning")

        return render_template("verify.html", result=result)

    # ---------------- Roles ----------------
    def university_logged_in() -> bool:
        return session.get("role") == "university"

    def university_required(fn):
        from functools import wraps

        @wraps(fn)
        def wrapper(*args, **kwargs):
            if not university_logged_in():
                flash("University access required.", "warning")
                return redirect(url_for("university_login"))
            return fn(*args, **kwargs)

        return wrapper

    # University env credentials (formerly admin)
    UNIVERSITY_EMAIL = os.environ.get("EDUCHAIN_ADMIN_EMAIL", "admin@educhain.local")
    UNIVERSITY_PASSWORD_HASH = os.environ.get(
        "EDUCHAIN_ADMIN_PASSWORD_HASH",
        generate_password_hash(os.environ.get("EDUCHAIN_ADMIN_PASSWORD", "admin123")),
    )

    @app.route("/university/login", methods=["GET", "POST"])
    @app.route("/admin/login", methods=["GET", "POST"])  # backward compat
    def university_login():
        if request.method == "POST":
            email = request.form.get("email", "").strip().lower()
            password = request.form.get("password", "")

            # First try to authenticate against DB users with role 'university'
            conn = get_db_connection()
            cur = conn.cursor()
            cur.execute("SELECT * FROM users WHERE email = ? AND role = 'university'", (email,))
            uni_user = cur.fetchone()
            conn.close()

            db_ok = False
            if uni_user:
                stored_hash = uni_user["password_hash"] or uni_user["password"]
                if stored_hash and check_password_hash(stored_hash, password):
                    db_ok = True

            # Fallback to environment-based admin credentials for backward compatibility
            env_ok = (email == UNIVERSITY_EMAIL and check_password_hash(UNIVERSITY_PASSWORD_HASH, password))

            if db_ok or env_ok:
                session.clear()
                session["role"] = "university"
                if uni_user:
                    session["user_id"] = uni_user["id"]
                    session["name"] = uni_user["name"]
                    session["student_id"] = uni_user["student_id"]
                    # Store university_id in session for dashboard scoping
                    session["university_id"] = uni_user["university_id"] if "university_id" in uni_user.keys() else None
                flash("University login successful.", "success")
                return redirect(url_for("university_upload_certificate"))

            flash("Invalid university credentials.", "danger")
        return render_template("university_login.html")

    @app.route("/university/logout")
    @app.route("/admin/logout")
    def university_logout():
        if university_logged_in():
            session.clear()
            flash("University logged out.", "info")
        return redirect(url_for("university_login"))

    @app.route("/university/upload_certificate", methods=["GET", "POST"])
    @app.route("/admin/upload_certificate", methods=["GET", "POST"])  # backward compat
    @university_required
    def university_upload_certificate():
        if request.method == "POST":
            student_id = request.form.get("student_id", "").strip()
            cert_name = request.form.get("name", "").strip()
            file = request.files.get("file")

            if not all([student_id, cert_name, file]):
                flash("Student ID, certificate name and PDF are required.", "danger")
                return render_template("admin_upload.html")

            if not allowed_file(file.filename):
                flash("Only PDF files are allowed.", "danger")
                return render_template("admin_upload.html")

            if file.mimetype not in ("application/pdf", "application/x-pdf"):
                flash("Invalid file type.", "danger")
                return render_template("admin_upload.html")

            timestamp = time.time()
            blockchain_id = generate_blockchain_id(student_id, cert_name, timestamp)

            safe_name = secure_filename(f"{student_id}_{int(timestamp)}_{file.filename}")
            save_path = os.path.join(UPLOAD_DIR, safe_name)
            file.save(save_path)

            issued_date = date.today().isoformat()

            conn = get_db_connection()
            cur = conn.cursor()
            cur.execute(
                """
                INSERT INTO certificates (student_id, name, issued_date, file_path, blockchain_id)
                VALUES (?, ?, ?, ?, ?)
                """,
                (student_id, cert_name, issued_date, safe_name, blockchain_id),
            )
            conn.commit()
            conn.close()

            flash("Certificate uploaded for student.", "success")
            return redirect(url_for("university_upload_certificate"))

        return render_template("university_upload.html")

    @app.route("/university/dashboard")
    @university_required
    def university_dashboard():
        uni_id_value = session.get("university_id")
        conn = get_db_connection()
        cur = conn.cursor()
        # Fetch counts and students linked to this university_id
        students = []
        if uni_id_value:
            cur.execute(
                "SELECT id, name, email, student_id FROM users WHERE role='student' AND university_id=? ORDER BY id DESC",
                (uni_id_value,),
            )
            students = cur.fetchall()
        # Also fetch certificates count per student for quick overview
        cert_counts = {}
        if students:
            student_ids = [row[3] if isinstance(row, tuple) else row["student_id"] for row in students]
            placeholders = ",".join(["?"] * len(student_ids))
            cur.execute(
                f"SELECT student_id, COUNT(*) as cnt FROM certificates WHERE student_id IN ({placeholders}) GROUP BY student_id",
                student_ids,
            )
            for r in cur.fetchall() or []:
                key = r[0] if isinstance(r, tuple) else r["student_id"]
                cert_counts[key] = r[1] if isinstance(r, tuple) else r["cnt"]
        conn.close()
        return render_template("university_dashboard.html", students=students, cert_counts=cert_counts, uni_id_value=uni_id_value)

    @app.route("/university/students/create", methods=["GET", "POST"])
    @university_required
    def university_students_create():
        uni_id_value = session.get("university_id")
        if not uni_id_value:
            flash("Your account is not linked to a University ID. Contact admin.", "warning")
            return redirect(url_for("university_dashboard"))
        if request.method == "POST":
            name = request.form.get("name", "").strip()
            email = request.form.get("email", "").strip().lower()
            student_id = request.form.get("student_id", "").strip()
            password = request.form.get("password", "")
            if not all([name, email, student_id, password]):
                flash("Name, email, student ID and password are required.", "danger")
                return render_template("university_student_form.html")
            conn = get_db_connection()
            cur = conn.cursor()
            # Ensure email uniqueness
            cur.execute("SELECT id FROM users WHERE lower(email)=?", (email,))
            if cur.fetchone():
                conn.close()
                flash("Email already exists. Use a different email.", "danger")
                return render_template("university_student_form.html")
            password_hash = generate_password_hash(password)
            cur.execute(
                "INSERT INTO users (name, email, password, password_hash, student_id, role, university_id) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (name, email, password_hash, password_hash, student_id, "student", uni_id_value),
            )
            conn.commit()
            conn.close()
            flash("Student account created.", "success")
            return redirect(url_for("university_dashboard"))
        return render_template("university_student_form.html")

    # ---------------- God (Super Admin) ----------------
    def god_logged_in() -> bool:
        return session.get("role") == "god"

    def god_required(fn):
        from functools import wraps

        @wraps(fn)
        def wrapper(*args, **kwargs):
            if not god_logged_in():
                flash("God access required.", "warning")
                return redirect(url_for("god_login"))
            return fn(*args, **kwargs)

        return wrapper

    GOD_EMAIL = os.environ.get("EDUCHAIN_GOD_EMAIL", "god@educhain.local")
    GOD_PASSWORD_HASH = os.environ.get(
        "EDUCHAIN_GOD_PASSWORD_HASH",
        generate_password_hash(os.environ.get("EDUCHAIN_GOD_PASSWORD", "godmode")),
    )

    @app.route("/god/login", methods=["GET", "POST"])
    def god_login():
        if request.method == "POST":
            email = request.form.get("email", "").strip().lower()
            password = request.form.get("password", "")
            if email == GOD_EMAIL and check_password_hash(GOD_PASSWORD_HASH, password):
                session.clear()
                session["role"] = "god"
                flash("Welcome, God.", "success")
                return redirect(url_for("god_management"))
            flash("Invalid God credentials.", "danger")
        return render_template("god_login.html")

    @app.route("/god/logout")
    def god_logout():
        if god_logged_in():
            session.clear()
            flash("God logged out.", "info")
        return redirect(url_for("god_login"))

    @app.route("/god/management")
    @god_required
    def god_management():
        conn = get_db_connection()
        cur = conn.cursor()
        cur.execute("SELECT * FROM users ORDER BY id DESC")
        users_list = cur.fetchall()
        cur.execute("SELECT * FROM users WHERE role = 'corporate' ORDER BY id DESC")
        corporates_list = cur.fetchall()
        cur.execute("SELECT * FROM universities ORDER BY id DESC")
        universities_list = cur.fetchall()
        conn.close()
        return render_template(
            "god_manage.html",
            users_list=users_list,
            corporates_list=corporates_list,
            universities_list=universities_list,
        )

    @app.route("/god/universities/<int:uni_id>")
    @god_required
    def god_university_detail(uni_id: int):
        conn = get_db_connection()
        cur = conn.cursor()
        cur.execute("SELECT * FROM universities WHERE id=?", (uni_id,))
        uni = cur.fetchone()
        if not uni:
            conn.close()
            abort(404)
        # Fetch students linked by university_id
        cur.execute(
            "SELECT id, name, email, student_id FROM users WHERE role='student' AND university_id=? ORDER BY id DESC",
            (uni["university_id"],),
        )
        students = cur.fetchall()
        # Fetch corporates linked by university_id
        cur.execute(
            "SELECT id, name, email FROM users WHERE role='corporate' AND university_id=? ORDER BY id DESC",
            (uni["university_id"],),
        )
        corporates = cur.fetchall()
        conn.close()
        return render_template("god_university_detail.html", uni=uni, students=students, corporates=corporates)

    # God - Users CRUD
    @app.route("/god/users/create", methods=["GET", "POST"])
    @god_required
    def god_users_create():
        default_role = request.args.get("role", "student")
        if request.method == "POST":
            name = request.form.get("name", "").strip()
            email = request.form.get("email", "").strip().lower()
            student_id = request.form.get("student_id", "").strip()
            role = request.form.get("role", "student").strip()
            password = request.form.get("password", "")
            university_id = request.form.get("university_id", "").strip()
            # Validate required fields
            if not all([name, email, role]):
                flash("Name, email and role are required.", "danger")
                return render_template("god_user_form.html", mode="create", default_role=default_role)

            conn = get_db_connection()
            cur = conn.cursor()
            # Email uniqueness
            cur.execute("SELECT id FROM users WHERE lower(email)=?", (email,))
            if cur.fetchone():
                conn.close()
                flash("Email already exists. Use a different email.", "danger")
                return render_template("god_user_form.html", mode="create", default_role=default_role)

            # Role-specific identifier required
            if role in ("student", "university") and not student_id:
                conn.close()
                missing = "Student ID" if role == "student" else "University ID"
                flash(f"{missing} is required for {role} role.", "danger")
                return render_template("god_user_form.html", mode="create", default_role=default_role)

            # Require password for non-student roles
            if role in ("university", "corporate", "god") and not password:
                conn.close()
                flash("Password is required for non-student roles.", "danger")
                return render_template("god_user_form.html", mode="create", default_role=default_role)

            password_hash = generate_password_hash(password) if password else None
            cur.execute(
                "INSERT INTO users (name, email, password, password_hash, student_id, role, university_id) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (name, email, password_hash, password_hash, student_id, role, (university_id if role in ("student", "corporate") else None)),
            )
            conn.commit()
            conn.close()
            flash("User created.", "success")
            return redirect(url_for("god_management"))
        # Fetch universities for selector
        conn = get_db_connection()
        cur = conn.cursor()
        cur.execute("SELECT id, university_id, name FROM universities ORDER BY name ASC")
        universities_list = cur.fetchall()
        conn.close()
        return render_template("god_user_form.html", mode="create", default_role=default_role, universities_list=universities_list)

    @app.route("/god/users/<int:user_id>/edit", methods=["GET", "POST"])
    @god_required
    def god_users_edit(user_id: int):
        conn = get_db_connection()
        cur = conn.cursor()
        if request.method == "POST":
            name = request.form.get("name", "").strip()
            email = request.form.get("email", "").strip().lower()
            student_id = request.form.get("student_id", "").strip()
            role = request.form.get("role", "student").strip()
            password = request.form.get("password", "")
            university_id = request.form.get("university_id", "").strip()
            # Basic required
            if not all([name, email, role]):
                conn.close()
                flash("Name, email and role are required.", "danger")
                return render_template("god_user_form.html", mode="edit", user={"id": user_id, "name": name, "email": email, "student_id": student_id, "role": role})

            # Email uniqueness (exclude current user)
            cur.execute("SELECT id FROM users WHERE lower(email)=? AND id<>?", (email, user_id))
            if cur.fetchone():
                conn.close()
                flash("Email already exists. Use a different email.", "danger")
                return render_template("god_user_form.html", mode="edit", user={"id": user_id, "name": name, "email": email, "student_id": student_id, "role": role})
            if role in ("student", "university") and not student_id:
                missing = "Student ID" if role == "student" else "University ID"
                flash(f"{missing} is required for {role} role.", "danger")
                conn.close()
                return render_template("god_user_form.html", mode="edit", user={"id": user_id, "name": name, "email": email, "student_id": student_id, "role": role})

            # If switching to non-student and there is no existing password, require entering one
            cur.execute("SELECT password_hash FROM users WHERE id=?", (user_id,))
            row = cur.fetchone()
            existing_hash = row[0] if row else None
            if role in ("university", "corporate", "god") and not (password or existing_hash):
                conn.close()
                flash("Password is required for non-student roles.", "danger")
                return render_template("god_user_form.html", mode="edit", user={"id": user_id, "name": name, "email": email, "student_id": student_id, "role": role})

            if password:
                password_hash = generate_password_hash(password)
                cur.execute(
                    "UPDATE users SET name=?, email=?, student_id=?, role=?, university_id=?, password=?, password_hash=? WHERE id=?",
                    (name, email, student_id, role, (university_id if role in ("student", "corporate") else None), password_hash, password_hash, user_id),
                )
            else:
                cur.execute(
                    "UPDATE users SET name=?, email=?, student_id=?, role=?, university_id=? WHERE id=?",
                    (name, email, student_id, role, (university_id if role in ("student", "corporate") else None), user_id),
                )
            conn.commit()
            conn.close()
            flash("User updated.", "success")
            return redirect(url_for("god_management"))
        cur.execute("SELECT * FROM users WHERE id=?", (user_id,))
        user_row = cur.fetchone()
        # Also fetch universities for the selector
        cur.execute("SELECT id, university_id, name FROM universities ORDER BY name ASC")
        universities_list = cur.fetchall()
        conn.close()
        if not user_row:
            abort(404)
        return render_template("god_user_form.html", mode="edit", user=user_row, universities_list=universities_list)

    @app.route("/god/users/<int:user_id>/delete", methods=["POST"]) 
    @god_required
    def god_users_delete(user_id: int):
        conn = get_db_connection()
        cur = conn.cursor()

        # Fetch the user to determine cascading deletions
        cur.execute("SELECT * FROM users WHERE id=?", (user_id,))
        user_row = cur.fetchone()
        if not user_row:
            conn.close()
            abort(404)

        # If the user is a student, delete their certificates and files
        role_value = (user_row[6] or "").lower() if len(user_row.keys()) > 6 else ((user_row["role"] or "").lower() if "role" in user_row.keys() else "")
        if role_value == "student":
            student_id = user_row[4] if len(user_row.keys()) > 4 else (user_row.get("student_id") if "student_id" in user_row.keys() else None)
            if student_id:
                cur.execute("SELECT id, file_path FROM certificates WHERE student_id=?", (student_id,))
                cert_rows = cur.fetchall() or []
                for cert in cert_rows:
                    file_path = cert[1] if isinstance(cert, tuple) else cert["file_path"]
                    if file_path:
                        abs_path = os.path.join(UPLOAD_DIR, file_path)
                        try:
                            if os.path.isfile(abs_path):
                                os.remove(abs_path)
                        except Exception:
                            pass
                cur.execute("DELETE FROM certificates WHERE student_id=?", (student_id,))

        # Delete the user record
        cur.execute("DELETE FROM users WHERE id=?", (user_id,))
        conn.commit()
        conn.close()
        flash("User and related data deleted.", "success")
        return redirect(url_for("god_management"))

    # God - Universities CRUD
    @app.route("/god/universities/create", methods=["GET", "POST"])
    @god_required
    def god_universities_create():
        if request.method == "POST":
            university_id = request.form.get("university_id", "").strip()
            name = request.form.get("name", "").strip()
            email = request.form.get("email", "").strip().lower()
            phone = request.form.get("phone", "").strip()
            address = request.form.get("address", "").strip()
            password = request.form.get("password", "")
            if not all([name, email, password]):
                flash("Name, email and password are required.", "danger")
                return render_template("god_university_form.html", mode="create")
            conn = get_db_connection()
            cur = conn.cursor()
            # Email uniqueness for associated user
            cur.execute("SELECT id FROM users WHERE lower(email)=?", (email,))
            if cur.fetchone():
                conn.close()
                flash("Email already exists. Use a different email.", "danger")
                return render_template("god_university_form.html", mode="create")
            # Insert university (with phone)
            cur.execute(
                "INSERT INTO universities (university_id, name, email, phone, address) VALUES (?, ?, ?, ?, ?)",
                (university_id, name, email, phone, address),
            )
            # Create associated university user account
            password_hash = generate_password_hash(password)
            cur.execute(
                "INSERT INTO users (name, email, password, password_hash, student_id, role, university_id) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (name, email, password_hash, password_hash, None, "university", university_id),
            )
            conn.commit()
            conn.close()
            flash("University created with login account.", "success")
            return redirect(url_for("god_management"))
        return render_template("god_university_form.html", mode="create")

    @app.route("/god/universities/<int:uni_id>/edit", methods=["GET", "POST"])
    @god_required
    def god_universities_edit(uni_id: int):
        conn = get_db_connection()
        cur = conn.cursor()
        if request.method == "POST":
            university_id = request.form.get("university_id", "").strip()
            name = request.form.get("name", "").strip()
            email = request.form.get("email", "").strip().lower()
            phone = request.form.get("phone", "").strip()
            address = request.form.get("address", "").strip()
            password = request.form.get("password", "")
            cur.execute(
                "UPDATE universities SET university_id=?, name=?, email=?, phone=?, address=? WHERE id=?",
                (university_id, name, email, phone, address, uni_id),
            )
            # Update associated university user (if exists)
            cur.execute("SELECT id FROM users WHERE role='university' AND university_id=?", (university_id,))
            uni_user = cur.fetchone()
            if uni_user:
                if password:
                    password_hash = generate_password_hash(password)
                    cur.execute(
                        "UPDATE users SET name=?, email=?, password=?, password_hash=? WHERE id=?",
                        (name, email, password_hash, password_hash, uni_user[0]),
                    )
                else:
                    cur.execute(
                        "UPDATE users SET name=?, email=? WHERE id=?",
                        (name, email, uni_user[0]),
                    )
            else:
                # If no user exists and a password is provided, create one
                if password:
                    password_hash = generate_password_hash(password)
                    cur.execute(
                        "INSERT INTO users (name, email, password, password_hash, student_id, role, university_id) VALUES (?, ?, ?, ?, ?, ?, ?)",
                        (name, email, password_hash, password_hash, None, "university", university_id),
                    )
            conn.commit()
            conn.close()
            flash("University updated.", "success")
            return redirect(url_for("god_management"))
        cur.execute("SELECT * FROM universities WHERE id=?", (uni_id,))
        uni_row = cur.fetchone()
        conn.close()
        if not uni_row:
            abort(404)
        return render_template("god_university_form.html", mode="edit", uni=uni_row)

    @app.route("/god/universities/<int:uni_id>/delete", methods=["POST"]) 
    @god_required
    def god_universities_delete(uni_id: int):
        conn = get_db_connection()
        cur = conn.cursor()
        cur.execute("DELETE FROM universities WHERE id=?", (uni_id,))
        conn.commit()
        conn.close()
        flash("University deleted.", "success")
        return redirect(url_for("god_management"))

    # ---------------- Corporate (Verifier) ----------------
    def corporate_logged_in() -> bool:
        return session.get("role") == "corporate"

    def corporate_required(fn):
        from functools import wraps

        @wraps(fn)
        def wrapper(*args, **kwargs):
            if not corporate_logged_in():
                flash("Corporate access required.", "warning")
                return redirect(url_for("corporate_login"))
            return fn(*args, **kwargs)

        return wrapper

    CORPORATE_EMAIL = os.environ.get("EDUCHAIN_CORP_EMAIL", "corp@educhain.local")
    CORPORATE_PASSWORD_HASH = os.environ.get(
        "EDUCHAIN_CORP_PASSWORD_HASH",
        generate_password_hash(os.environ.get("EDUCHAIN_CORP_PASSWORD", "verifyonly")),
    )

    @app.route("/corporate/login", methods=["GET", "POST"])
    def corporate_login():
        if request.method == "POST":
            email = request.form.get("email", "").strip().lower()
            password = request.form.get("password", "")
            # Try DB corporate user first
            conn = get_db_connection()
            cur = conn.cursor()
            cur.execute("SELECT * FROM users WHERE email = ? AND role = 'corporate'", (email,))
            corp_user = cur.fetchone()
            conn.close()
            db_ok = False
            if corp_user:
                stored_hash = corp_user["password_hash"] or corp_user["password"]
                if stored_hash and check_password_hash(stored_hash, password):
                    db_ok = True
            if db_ok or (email == CORPORATE_EMAIL and check_password_hash(CORPORATE_PASSWORD_HASH, password)):
                session.clear()
                session["role"] = "corporate"
                session["corp_email"] = email
                flash("Corporate login successful.", "success")
                return redirect(url_for("corporate_verify"))
            else:
                flash("Invalid corporate credentials.", "danger")
        return render_template("corporate_login.html")

    @app.route("/corporate/logout")
    def corporate_logout():
        if corporate_logged_in():
            session.clear()
            flash("Corporate logged out.", "info")
        return redirect(url_for("corporate_login"))

    @app.route("/corporate/verify", methods=["GET", "POST"])
    @corporate_required
    def corporate_verify():
        result = None
        if request.method == "POST":
            blockchain_id = request.form.get("blockchain_id", "").strip()
            if not blockchain_id:
                flash("Blockchain ID is required.", "danger")
            else:
                conn = get_db_connection()
                cur = conn.cursor()
                cur.execute(
                    "SELECT * FROM certificates WHERE blockchain_id = ?",
                    (blockchain_id,),
                )
                result = cur.fetchone()
                conn.close()
                if not result:
                    flash("No matching certificate found.", "warning")
        return render_template("corporate_verify.html", result=result)


app = create_app()


if __name__ == "__main__":
    app.run(debug=True)


