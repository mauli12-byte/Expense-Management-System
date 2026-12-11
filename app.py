
from flask import (
    Flask, render_template, request,
    redirect, url_for, session, flash
)
from werkzeug.security import generate_password_hash, check_password_hash
from functools import wraps
from database import get_db_connection
from config import SECRET_KEY
from datetime import date
import os
import uuid
from werkzeug.utils import secure_filename
from flask import send_from_directory, abort
from flask import jsonify

from reportlab.lib.pagesizes import A4
from reportlab.pdfgen import canvas
from datetime import date
import pandas as pd
import numpy as np
import io
from flask import send_file
app = Flask(__name__)
app.secret_key = SECRET_KEY


REPORT_FOLDER = os.path.join(app.root_path, "reports")

os.makedirs(REPORT_FOLDER, exist_ok=True)
# File upload configuration
app.config["UPLOAD_FOLDER"] = os.path.join(
    app.root_path, "static", "uploads"
)

app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024

os.makedirs(app.config["UPLOAD_FOLDER"], exist_ok=True)

ALLOWED_EXTENSIONS = {"pdf", "jpg", "jpeg", "png"}


def allowed_file(filename):
    return (
        "." in filename
        and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS
    )

# -------------------------------
# Role-based access protection
# -------------------------------
def login_required(role=None):
    def decorator(func):
        @wraps(func)
        def wrapper(*args, **kwargs):
            if "user_id" not in session:
                return redirect(url_for("login"))

            if role and session.get("role") != role:
                return "Access denied!", 403

            return func(*args, **kwargs)
        return wrapper
    return decorator


# -------------------------------
# Home page
# -------------------------------
@app.route("/")
def home():
    if "user_id" in session:
        return redirect(url_for("dashboard"))

    return redirect(url_for("login"))


# -------------------------------
# User Registration
# -------------------------------
@app.route("/register", methods=["GET", "POST"])
def register():

    if request.method == "POST":
        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip().lower()
        employee_id = request.form.get("employee_id", "").strip()
        department = request.form.get("department", "").strip()
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")

        if not all([name, email, password, confirm_password]):
            flash("Please fill in all required fields.", "danger")
            return redirect(url_for("register"))

        if password != confirm_password:
            flash("Passwords do not match.", "danger")
            return redirect(url_for("register"))

        if len(password) < 8:
            flash("Password must contain at least 8 characters.", "danger")
            return redirect(url_for("register"))

        hashed_password = generate_password_hash(password)

        connection = get_db_connection()

        if connection is None:
            flash("Database connection failed.", "danger")
            return redirect(url_for("register"))

        cursor = connection.cursor()

        try:
            cursor.execute("""
                INSERT INTO users
                (name, email, password, employee_id,
                 department, role, account_status)
                VALUES (%s, %s, %s, %s, %s, 'user', 'pending')
            """, (
                name, email, hashed_password,
                employee_id or None, department or None
            ))

            connection.commit()
            flash(
                "Registration successful! Wait for Admin approval.",
                "success"
            )
            return redirect(url_for("login"))

        except Exception:
            connection.rollback()
            flash(
                "Registration failed. This email or employee ID may already exist.",
                "danger"
            )

        finally:
            cursor.close()
            connection.close()

    return render_template("register.html")


# -------------------------------
# Login
# -------------------------------
@app.route("/login", methods=["GET", "POST"])
def login():

    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        connection = get_db_connection()

        if connection is None:
            flash("Database connection failed.", "danger")
            return redirect(url_for("login"))

        cursor = connection.cursor(dictionary=True)

        try:
            cursor.execute("""
                SELECT * FROM users
                WHERE email = %s
            """, (email,))

            user = cursor.fetchone()

            if user and check_password_hash(user["password"], password):

                if user["account_status"] != "active":
                    flash(
                        "Your account is pending approval or inactive.",
                        "warning"
                    )
                    return redirect(url_for("login"))

                session.clear()
                session["user_id"] = user["user_id"]
                session["name"] = user["name"]
                session["role"] = user["role"]

                return redirect(url_for("dashboard"))

            flash("Invalid email or password.", "danger")

        finally:
            cursor.close()
            connection.close()

    return render_template("login.html")


# -------------------------------
# Dashboard redirection
# -------------------------------
@app.route("/dashboard")
@login_required()
def dashboard():

    role = session.get("role")

    if role == "admin":
        return redirect(url_for("admin_dashboard"))

    elif role == "manager":
        return redirect(url_for("manager_dashboard"))

    elif role == "user":
        return redirect(url_for("user_dashboard"))

    return "Invalid role!"



# --------------------------------
# Admin Dashboard
# --------------------------------
@app.route("/admin/dashboard")
@login_required("admin")
def admin_dashboard():

    connection = get_db_connection()

    if connection is None:
        return "Database connection failed!"

    cursor = connection.cursor(dictionary=True)

    try:
        # Get employee and manager statistics
        cursor.execute("""
            SELECT
                COUNT(CASE WHEN role = 'user' THEN 1 END) AS total_users,
                COUNT(CASE WHEN role = 'user'
                    AND account_status = 'pending' THEN 1 END)
                    AS pending_users,
                COUNT(CASE WHEN role = 'manager' THEN 1 END)
                    AS total_managers
            FROM users
            WHERE role IN ('user', 'manager')
        """)

        user_stats = cursor.fetchone()

        # Get expense statistics
        cursor.execute("""
            SELECT
                COUNT(*) AS total_expenses,
                SUM(status = 'Pending') AS pending_expenses,
                SUM(status = 'Approved') AS approved_expenses,
                SUM(status = 'Rejected') AS rejected_expenses
            FROM expenses
        """)

        expense_stats = cursor.fetchone()

        return render_template(
            "admin_dashboard.html",
            user_stats=user_stats,
            expense_stats=expense_stats
        )

    finally:
        cursor.close()
        connection.close()



# --------------------------------
# View and Manage Employees
# --------------------------------
@app.route("/admin/users")
@login_required("admin")
def manage_users():

    connection = get_db_connection()

    if connection is None:
        return "Database connection failed!"

    cursor = connection.cursor(dictionary=True)

    try:
        cursor.execute("""
            SELECT
                u.user_id,
                u.name,
                u.email,
                u.employee_id,
                u.department,
                u.role,
                u.account_status,
                u.manager_id,
                m.name AS manager_name
            FROM users u
            LEFT JOIN users m ON u.manager_id = m.user_id
            ORDER BY u.created_at DESC
        """)

        users = cursor.fetchall()

        cursor.execute("""
            SELECT user_id, name
            FROM users
            WHERE role = 'manager'
              AND account_status = 'active'
        """)

        managers = cursor.fetchall()

        return render_template(
            "manage_users.html",
            users=users,
            managers=managers
        )

    finally:
        cursor.close()
        connection.close()


# --------------------------------
# Activate Employee and Assign Manager
# --------------------------------
@app.route("/admin/activate-user/<int:user_id>", methods=["POST"])
@login_required("admin")
def activate_user(user_id):

    manager_id = request.form.get("manager_id")

    if not manager_id:
        flash("Please select a manager.", "warning")
        return redirect(url_for("manage_users"))

    connection = get_db_connection()

    if connection is None:
        flash("Database connection failed.", "danger")
        return redirect(url_for("manage_users"))

    cursor = connection.cursor(dictionary=True)

    try:
        # Confirm that the selected manager is active
        cursor.execute("""
            SELECT user_id
            FROM users
            WHERE user_id = %s
              AND role = 'manager'
              AND account_status = 'active'
        """, (manager_id,))

        manager = cursor.fetchone()

        if not manager:
            flash("Please select a valid active manager.", "danger")
            return redirect(url_for("manage_users"))

        # Activate employee and assign manager
        cursor.execute("""
            UPDATE users
            SET account_status = 'active',
                manager_id = %s
            WHERE user_id = %s
              AND role = 'user'
        """, (manager_id, user_id))

        if cursor.rowcount == 0:
            connection.rollback()
            flash("Employee not found.", "warning")
        else:
            connection.commit()
            flash("Employee activated and manager assigned!", "success")

    except Exception as error:
        connection.rollback()
        flash("Error updating employee: " + str(error), "danger")

    finally:
        cursor.close()
        connection.close()

    return redirect(url_for("manage_users"))


# --------------------------------
# Create Manager Account
# --------------------------------
@app.route("/admin/create-manager", methods=["GET", "POST"])
@login_required("admin")
def create_manager():

    if request.method == "POST":

        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip().lower()
        employee_id = request.form.get("employee_id", "").strip()
        department = request.form.get("department", "").strip()
        password = request.form.get("password", "")

        if not all([name, email, password]):
            flash("Please fill in all required fields.", "danger")
            return redirect(url_for("create_manager"))

        if len(password) < 8:
            flash("Password must contain at least 8 characters.", "danger")
            return redirect(url_for("create_manager"))

        hashed_password = generate_password_hash(password)

        connection = get_db_connection()

        if connection is None:
            flash("Database connection failed.", "danger")
            return redirect(url_for("create_manager"))

        cursor = connection.cursor()

        try:
            cursor.execute("""
                INSERT INTO users
                (name, email, password, employee_id,
                 department, role, account_status)
                VALUES (%s, %s, %s, %s, %s, 'manager', 'active')
            """, (
                name, email, hashed_password,
                employee_id or None, department or None
            ))

            connection.commit()
            flash("Manager account created successfully!", "success")
            return redirect(url_for("manage_users"))

        except Exception:
            connection.rollback()
            flash("Email or employee ID already exists.", "danger")

        finally:
            cursor.close()
            connection.close()

    return render_template("create_manager.html")


# --------------------------------
# View All Expense Requests
# --------------------------------
@app.route("/admin/expenses")
@login_required("admin")
def admin_expenses():

    connection = get_db_connection()

    if connection is None:
        return "Database connection failed!"

    cursor = connection.cursor(dictionary=True)

    try:
        cursor.execute("""
            SELECT
                e.expense_id,
                u.name AS employee_name,
                c.category_name,
                e.expense_date,
                e.purpose,
                e.amount,
                e.status,
                e.manager_remarks
            FROM expenses e
            JOIN users u ON e.user_id = u.user_id
            JOIN categories c ON e.category_id = c.category_id
            ORDER BY e.created_at DESC
        """)

        expenses = cursor.fetchall()

        return render_template(
            "admin_expenses.html",
            expenses=expenses
        )

    finally:
        cursor.close()
        connection.close()



# --------------------------------
# Manager Dashboard
# --------------------------------
@app.route("/manager/dashboard")
@login_required("manager")
def manager_dashboard():

    manager_id = session["user_id"]

    connection = get_db_connection()

    if connection is None:
        return "Database connection failed!"

    cursor = connection.cursor(dictionary=True)

    try:
        cursor.execute("""
            SELECT
                COUNT(*) AS total_expenses,
                COUNT(CASE WHEN status = 'Pending'
                    THEN 1 END) AS pending_expenses,
                COUNT(CASE WHEN status = 'Approved'
                    THEN 1 END) AS approved_expenses,
                COUNT(CASE WHEN status = 'Rejected'
                    THEN 1 END) AS rejected_expenses
            FROM expenses
            WHERE manager_id = %s
        """, (manager_id,))

        expense_stats = cursor.fetchone()

        cursor.execute("""
            SELECT COUNT(DISTINCT user_id) AS total_employees
            FROM expenses
            WHERE manager_id = %s
        """, (manager_id,))

        employee_stats = cursor.fetchone()

        return render_template(
            "manager_dashboard.html",
            expense_stats=expense_stats,
            employee_stats=employee_stats
        )

    finally:
        cursor.close()
        connection.close()


# --------------------------------
# View Assigned Employee Expenses
# --------------------------------
@app.route("/manager/expenses")
@login_required("manager")
def manager_expenses():

    connection = get_db_connection()

    if connection is None:
        return "Database connection failed!"

    cursor = connection.cursor(dictionary=True)

    try:
        cursor.execute("""
            SELECT
                e.expense_id,
                u.name AS employee_name,
                u.employee_id,
                u.department,
                c.category_name,
                e.expense_date,
                e.purpose,
                e.amount,
                e.bill_file,
                e.status,
                e.manager_remarks,
                e.created_at
            FROM expenses e
            JOIN users u ON e.user_id = u.user_id
            JOIN categories c ON e.category_id = c.category_id
            WHERE e.manager_id = %s
            ORDER BY e.created_at DESC
        """, (session["user_id"],))

        expenses = cursor.fetchall()

        return render_template(
            "manager_expenses.html",
            expenses=expenses
        )

    finally:
        cursor.close()
        connection.close()
@app.route("/manager/bill/<int:expense_id>")
@login_required("manager")
def manager_view_bill(expense_id):

    connection = get_db_connection()

    if connection is None:
        return "Database connection failed!"

    cursor = connection.cursor(dictionary=True)

    try:
        cursor.execute("""
            SELECT bill_file
            FROM expenses
            WHERE expense_id = %s
              AND manager_id = %s
        """, (expense_id, session["user_id"]))

        expense = cursor.fetchone()

        if not expense or not expense["bill_file"]:
            abort(404)

        return send_from_directory(
            app.config["UPLOAD_FOLDER"],
            expense["bill_file"],
            as_attachment=False
        )

    finally:
        cursor.close()
        connection.close()

#review-expense
@app.route("/manager/review-expense/<int:expense_id>",
           methods=["POST"])
@login_required("manager")
def review_expense(expense_id):

    status = request.form.get("status")
    remarks = request.form.get("remarks", "").strip()

    if status not in ["Approved", "Rejected"]:
        flash("Invalid status!")
        return redirect(url_for("manager_expenses"))

    if not remarks:
        flash("Please enter remarks!")
        return redirect(url_for("manager_expenses"))

    connection = get_db_connection()

    if connection is None:
        return "Database connection failed!"

    cursor = connection.cursor(dictionary=True)

    try:
        manager_id = session["user_id"]

        # Check expense and assigned employee
        cursor.execute("""
            SELECT expense_id, user_id, status
            FROM expenses
            WHERE expense_id = %s AND manager_id = %s
        """, (expense_id, manager_id))

        expense = cursor.fetchone()

        if expense is None:
            flash("Expense not found!")
            return redirect(url_for("manager_expenses"))

        if expense["status"] != "Pending":
            flash("This expense has already been reviewed!")
            return redirect(url_for("manager_expenses"))

        # Update expense status
        cursor.execute("""
            UPDATE expenses
            SET status = %s,
                manager_remarks = %s,
                reviewed_at = NOW()
            WHERE expense_id = %s AND manager_id = %s
              AND status = 'Pending'
        """, (status, remarks, expense_id, manager_id))

        # Save expense history
        cursor.execute("""
            INSERT INTO expense_history
            (expense_id, previous_status, new_status,
             changed_by, remarks)
            VALUES (%s, %s, %s, %s, %s)
        """, (
            expense_id,
            "Pending",
            status,
            manager_id,
            remarks
        ))

        # Create notification for employee
        message = (
            f"Your expense #{expense_id} has been "
            f"{status.lower()} by your manager."
        )

        cursor.execute("""
            INSERT INTO notifications
            (user_id, expense_id, message)
            VALUES (%s, %s, %s)
        """, (
            expense["user_id"],
            expense_id,
            message
        ))

        connection.commit()

        flash(f"Expense {status} successfully!")

    except Exception as error:
        connection.rollback()
        print("Review error:", error)
        flash("Something went wrong!")

    finally:
        cursor.close()
        connection.close()

    return redirect(url_for("manager_expenses"))

# --------------------------------
# User Dashboard
# --------------------------------
@app.route("/user/dashboard")
@login_required("user")
def user_dashboard():

    user_id = session["user_id"]

    connection = get_db_connection()

    if connection is None:
        return "Database connection failed!"

    cursor = connection.cursor(dictionary=True)

    try:
        cursor.execute("""
            SELECT
                COUNT(*) AS total_expenses,
                SUM(status = 'Pending') AS pending_expenses,
                SUM(status = 'Approved') AS approved_expenses,
                SUM(status = 'Rejected') AS rejected_expenses
            FROM expenses
            WHERE user_id = %s
        """, (user_id,))

        expense_stats = cursor.fetchone()

        cursor.execute("""
            SELECT
                e.expense_id,
                c.category_name,
                e.expense_date,
                e.amount,
                e.status,
                e.manager_remarks
            FROM expenses e
            JOIN categories c
                ON e.category_id = c.category_id
            WHERE e.user_id = %s
            ORDER BY e.created_at DESC
            LIMIT 5
        """, (user_id,))

        recent_expenses = cursor.fetchall()

        return render_template(
            "user_dashboard.html",
            expense_stats=expense_stats,
            recent_expenses=recent_expenses
        )

    finally:
        cursor.close()
        connection.close()

# --------------------------------
# Submit New Expense
# --------------------------------
@app.route("/user/submit-expense", methods=["GET", "POST"])
@login_required("user")
def submit_expense():

    connection = get_db_connection()

    if connection is None:
        return "Database connection failed!"

    cursor = connection.cursor(dictionary=True)

    try:
        if request.method == "POST":

            category_id = request.form.get("category_id")
            expense_date = request.form.get("expense_date")
            purpose = request.form.get("purpose", "").strip()
            amount = request.form.get("amount")
            bill = request.files.get("bill")

            if not all([category_id, expense_date, purpose, amount]):
                flash("Please fill in all required fields.", "danger")
                return redirect(url_for("submit_expense"))

            try:
                expense_amount = float(amount)

                if not (0 < expense_amount <= 150000):
                    raise ValueError

            except ValueError:
                flash("Enter a valid expense amount.", "danger")
                return redirect(url_for("submit_expense"))

            # Check whether category is active
            cursor.execute("""
                SELECT category_id
                FROM categories
                WHERE category_id = %s
                  AND is_active = TRUE
            """, (category_id,))

            category = cursor.fetchone()

            if not category:
                flash("Please select a valid expense category.", "danger")
                return redirect(url_for("submit_expense"))

            # Get employee's assigned manager
            cursor.execute("""
                SELECT manager_id
                FROM users
                WHERE user_id = %s
                  AND role = 'user'
                  AND account_status = 'active'
            """, (session["user_id"],))

            employee = cursor.fetchone()

            if not employee or not employee["manager_id"]:
                flash(
                    "No manager is assigned to your account. Contact Admin.",
                    "warning"
                )
                return redirect(url_for("submit_expense"))

            # Validate uploaded bill
            if not bill or bill.filename == "":
                flash("Please upload your expense bill.", "danger")
                return redirect(url_for("submit_expense"))

            if not allowed_file(bill.filename):
                flash("Only PDF, JPG, JPEG and PNG files are allowed.", "danger")
                return redirect(url_for("submit_expense"))

            # Generate a unique filename
            original_name = secure_filename(bill.filename)
            extension = original_name.rsplit(".", 1)[1].lower()
            new_filename = f"{uuid.uuid4().hex}.{extension}"

            file_path = os.path.join(
                app.config["UPLOAD_FOLDER"],
                new_filename
            )

            try:
                bill.save(file_path)

                cursor.execute("""
                    INSERT INTO expenses
                    (user_id, manager_id, category_id, expense_date,
                     purpose, amount, bill_file, status)
                    VALUES (%s, %s, %s, %s, %s, %s, %s, 'Pending')
                """, (
                    session["user_id"],
                    employee["manager_id"],
                    category_id,
                    expense_date,
                    purpose,
                    expense_amount,
                    new_filename
                ))

                expense_id = cursor.lastrowid

                # Save initial expense history
                cursor.execute("""
                    INSERT INTO expense_history
                    (expense_id, previous_status, new_status,
                     changed_by, remarks)
                    VALUES (%s, NULL, 'Pending', %s, %s)
                """, (
                    expense_id,
                    session["user_id"],
                    "Expense request submitted"
                ))

                connection.commit()

                flash("Expense submitted successfully!", "success")
                return redirect(url_for("user_history"))

            except Exception:
                connection.rollback()

                if os.path.exists(file_path):
                    os.remove(file_path)

                flash("Unable to submit expense. Please try again.", "danger")
                return redirect(url_for("submit_expense"))

        # Load active expense categories
        cursor.execute("""
            SELECT category_id, category_name, max_limit
            FROM categories
            WHERE is_active = TRUE
            ORDER BY category_name
        """)

        categories = cursor.fetchall()

        return render_template(
            "submit_expense.html",
            categories=categories
        )

    finally:
        cursor.close()
        connection.close()


# --------------------------------
# User Expense History
# --------------------------------
@app.route("/user/history")
@login_required("user")
def user_history():

    connection = get_db_connection()

    if connection is None:
        return "Database connection failed!"

    cursor = connection.cursor(dictionary=True)

    try:
        cursor.execute("""
    SELECT
        e.expense_id,
        c.category_name,
        e.expense_date,
        e.purpose,
        e.amount,
        e.status,
        e.manager_remarks,
        e.bill_file,
        e.created_at,
        r.payment_status

    FROM expenses e

    JOIN categories c
        ON e.category_id = c.category_id

    LEFT JOIN reimbursements r
        ON e.expense_id = r.expense_id

    WHERE e.user_id = %s

    ORDER BY e.created_at DESC

""", (session["user_id"],))

        expenses = cursor.fetchall()

        return render_template(
            "user_history.html",
            expenses=expenses
        )

    finally:
        cursor.close()
        connection.close()




# --------------------------------
# View Company Expense Policies
# --------------------------------
@app.route("/user/policies")
@login_required("user")
def user_policies():

    connection = get_db_connection()

    if connection is None:
        return "Database connection failed!"

    cursor = connection.cursor(dictionary=True)

    try:
        cursor.execute("""
            SELECT
                category_name,
                max_limit,
                policy_description
            FROM categories
            WHERE is_active = TRUE
            ORDER BY category_name
        """)

        policies = cursor.fetchall()

        return render_template(
            "user_policies.html",
            policies=policies
        )

    finally:
        cursor.close()
        connection.close()



# --------------------------------
# View Own Uploaded Bill
# --------------------------------
@app.route("/user/bill/<int:expense_id>")
@login_required("user")
def view_own_bill(expense_id):

    connection = get_db_connection()

    if connection is None:
        return "Database connection failed!"

    cursor = connection.cursor(dictionary=True)

    try:
        cursor.execute("""
            SELECT bill_file
            FROM expenses
            WHERE expense_id = %s
              AND user_id = %s
        """, (expense_id, session["user_id"]))

        expense = cursor.fetchone()

        if not expense or not expense["bill_file"]:
            abort(404)

        return send_from_directory(
            app.config["UPLOAD_FOLDER"],
            expense["bill_file"],
            as_attachment=False
        )

    finally:
        cursor.close()
        connection.close()

@app.route("/user/notifications")
@login_required("user")
def user_notifications():

    connection = get_db_connection()

    if connection is None:
        return "Database connection failed!"

    cursor = connection.cursor(dictionary=True)

    try:
        cursor.execute("""
            SELECT notification_id, expense_id,
                   message, is_read, created_at
            FROM notifications
            WHERE user_id = %s
            ORDER BY created_at DESC
        """, (session["user_id"],))

        notifications = cursor.fetchall()

        return render_template(
            "user_notifications.html",
            notifications=notifications
        )

    finally:
        cursor.close()
        connection.close()


@app.route("/user/mark-notification-read/<int:notification_id>",
           methods=["POST"])
@login_required("user")
def mark_notification_read(notification_id):

    connection = get_db_connection()

    if connection is None:
        return "Database connection failed!"

    cursor = connection.cursor()

    try:
        cursor.execute("""
            UPDATE notifications
            SET is_read = TRUE
            WHERE notification_id = %s
              AND user_id = %s
        """, (notification_id, session["user_id"]))

        connection.commit()
        flash("Notification marked as read!")

    finally:
        cursor.close()
        connection.close()

    return redirect(url_for("user_notifications"))

@app.route("/user/expense-history/<int:expense_id>")
@login_required("user")
def user_expense_history(expense_id):

    connection = get_db_connection()

    if connection is None:
        return "Database connection failed!"

    cursor = connection.cursor(dictionary=True)

    try:
        cursor.execute("""
            SELECT h.previous_status,
                   h.new_status,
                   h.remarks,
                   h.changed_at,
                   u.name AS changed_by_name
            FROM expense_history h
            JOIN expenses e
                ON h.expense_id = e.expense_id
            JOIN users u
                ON h.changed_by = u.user_id
            WHERE h.expense_id = %s
              AND e.user_id = %s
            ORDER BY h.changed_at DESC
        """, (expense_id, session["user_id"]))

        history = cursor.fetchall()

        return render_template(
            "expense_history.html",
            history=history,
            expense_id=expense_id
        )

    finally:
        cursor.close()
        connection.close()

# -------------------------------
# Logout
# -------------------------------
@app.route("/logout")
@login_required()
def logout():
    session.clear()
    flash("You have logged out successfully.", "success")
    return redirect(url_for("login"))

@app.route("/admin/reimbursements")
@login_required("admin")
def admin_reimbursements():

    connection = get_db_connection()

    if connection is None:
        return "Database connection failed!"

    cursor = connection.cursor(dictionary=True)

    try:
        cursor.execute("""
            SELECT
                e.expense_id,
                u.name AS employee_name,
                e.amount,
                e.expense_date,
                c.category_name
            FROM expenses e
            JOIN users u ON e.user_id = u.user_id
            JOIN categories c ON e.category_id = c.category_id
            LEFT JOIN reimbursements r
                ON e.expense_id = r.expense_id
            WHERE e.status = 'Approved'
              AND (r.reimbursement_id IS NULL
                   OR r.payment_status = 'Unpaid')
            ORDER BY e.created_at DESC
        """)

        expenses = cursor.fetchall()

        return render_template(
            "admin_reimbursements.html",
            expenses=expenses
        )

    finally:
        cursor.close()
        connection.close()

def generate_reimbursement_pdf(expense, payment_date):

    file_name = f"reimbursement_{expense['expense_id']}.pdf"

    file_path = os.path.join(REPORT_FOLDER, file_name)

    pdf = canvas.Canvas(file_path, pagesize=A4)

    pdf.setFont("Helvetica-Bold", 18)
    pdf.drawString(170, 800, "REIMBURSEMENT REPORT")

    pdf.setFont("Helvetica", 12)

    pdf.drawString(50, 750, f"Expense ID: {expense['expense_id']}")
    pdf.drawString(50, 720, f"Employee: {expense['employee_name']}")
    pdf.drawString(50, 690, f"Category: {expense['category_name']}")
    pdf.drawString(50, 660, f"Purpose: {expense['purpose']}")
    pdf.drawString(50, 630, f"Expense Date: {expense['expense_date']}")
    pdf.drawString(50, 600, f"Amount Paid: Rs. {expense['amount']}")
    pdf.drawString(50, 570, f"Payment Date: {payment_date}")
    pdf.drawString(50, 540, "Payment Status: PAID")

    pdf.save()

    return file_path

@app.route("/admin/mark-reimbursed/<int:expense_id>",
           methods=["POST"])
@login_required("admin")
def mark_reimbursed(expense_id):

    connection = get_db_connection()

    if connection is None:
        return "Database connection failed!"

    cursor = connection.cursor(dictionary=True)

    try:
        cursor.execute("""
            SELECT e.expense_id, e.amount, e.purpose,
                   e.expense_date, u.name AS employee_name,
                   c.category_name
            FROM expenses e
            JOIN users u ON e.user_id = u.user_id
            JOIN categories c ON e.category_id = c.category_id
            WHERE e.expense_id = %s
              AND e.status = 'Approved'
        """, (expense_id,))

        expense = cursor.fetchone()

        if expense is None:
            flash("Approved expense not found!")
            return redirect(url_for("admin_reimbursements"))

        cursor.execute("""
            SELECT reimbursement_id, payment_status
            FROM reimbursements
            WHERE expense_id = %s
        """, (expense_id,))

        reimbursement = cursor.fetchone()

        if reimbursement and reimbursement["payment_status"] == "Paid":
            flash("This expense is already paid!")
            return redirect(url_for("admin_reimbursements"))

        payment_date = date.today()

        if reimbursement:
            cursor.execute("""
                UPDATE reimbursements
                SET paid_amount = %s,
                    payment_status = 'Paid',
                    payment_date = %s,
                    processed_by = %s
                WHERE expense_id = %s
            """, (
                expense["amount"],
                payment_date,
                session["user_id"],
                expense_id
            ))

        else:
            cursor.execute("""
                INSERT INTO reimbursements
                (expense_id, paid_amount, payment_status,
                 payment_date, processed_by)
                VALUES (%s, %s, 'Paid', %s, %s)
            """, (
                expense_id,
                expense["amount"],
                payment_date,
                session["user_id"]
            ))

        # Generate PDF
        file_path = generate_reimbursement_pdf(
            expense, payment_date
        )

        # Save report path
        cursor.execute("""
            INSERT INTO reports (expense_id, file_path)
            VALUES (%s, %s)
            ON DUPLICATE KEY UPDATE
            file_path = VALUES(file_path),
            generated_at = CURRENT_TIMESTAMP
        """, (expense_id, file_path))

        connection.commit()

        flash("Payment recorded and PDF generated successfully!")

    except Exception as error:
        connection.rollback()
        print("Reimbursement error:", error)
        flash("Something went wrong while processing payment!")

    finally:
        cursor.close()
        connection.close()

    return redirect(url_for("admin_reimbursements"))

@app.route("/user/download-report/<int:expense_id>")
@login_required("user")
def download_reimbursement_report(expense_id):

    connection = get_db_connection()

    if connection is None:
        return "Database connection failed!"

    cursor = connection.cursor(dictionary=True)

    try:
        cursor.execute("""
            SELECT r.file_path
            FROM reports r
            JOIN expenses e ON r.expense_id = e.expense_id
            JOIN reimbursements p ON r.expense_id = p.expense_id
            WHERE r.expense_id = %s
              AND e.user_id = %s
              AND p.payment_status = 'Paid'
        """, (expense_id, session["user_id"]))

        report = cursor.fetchone()

        if report is None:
            abort(404)

        return send_from_directory(
            REPORT_FOLDER,
            os.path.basename(report["file_path"]),
            as_attachment=True
        )

    finally:
        cursor.close()
        connection.close()


@app.route("/admin/analytics")
@login_required("admin")
def admin_analytics():

    search = request.args.get("search", "").strip()
    status = request.args.get("status", "").strip()

    connection = get_db_connection()

    if connection is None:
        return "Database connection failed!"

    cursor = connection.cursor(dictionary=True)

    try:
        # 1. Fetch expense records
        query = """
            SELECT
                e.expense_id,
                u.name AS employee_name,
                u.department,
                c.category_name,
                e.expense_date,
                e.purpose,
                e.amount,
                e.status,
                COALESCE(r.payment_status, 'Unpaid')
                    AS payment_status
            FROM expenses e
            JOIN users u
                ON e.user_id = u.user_id
            JOIN categories c
                ON e.category_id = c.category_id
            LEFT JOIN reimbursements r
                ON e.expense_id = r.expense_id
            WHERE 1=1
        """

        values = []

        if search:
            query += " AND u.name LIKE %s"
            values.append("%" + search + "%")

        if status in ["Pending", "Approved", "Rejected"]:
            query += " AND e.status = %s"
            values.append(status)

        query += " ORDER BY e.created_at DESC"

        cursor.execute(query, tuple(values))
        expenses = cursor.fetchall()

        # 2. Basic summary
        total_expenses = len(expenses)

        total_amount = sum(
            float(item["amount"]) for item in expenses
        )

        average_amount = (
            total_amount / total_expenses
            if total_expenses > 0 else 0
        )

        # 3. Category-wise expense analysis
        category_data = {}

        for item in expenses:
            category = item["category_name"]
            amount = float(item["amount"])

            category_data[category] = (
                category_data.get(category, 0) + amount
            )

        category_labels = list(category_data.keys())
        category_amounts = list(category_data.values())

        # 4. Paid vs unpaid analysis
        # Only approved expenses are considered here.
        paid_amount = 0
        unpaid_amount = 0

        for item in expenses:

            if item["status"] == "Approved":

                amount = float(item["amount"])

                if item["payment_status"] == "Paid":
                    paid_amount += amount
                else:
                    unpaid_amount += amount

        # 5. Monthly expense trend
        monthly_data = {}

        for item in expenses:

            month = item["expense_date"].strftime("%Y-%m")
            amount = float(item["amount"])

            monthly_data[month] = (
                monthly_data.get(month, 0) + amount
            )

        monthly_labels = sorted(monthly_data.keys())

        monthly_amounts = [
            monthly_data[month]
            for month in monthly_labels
        ]

        return render_template(
            "admin_analytics.html",
            expenses=expenses,
            total_expenses=total_expenses,
            total_amount=total_amount,
            average_amount=average_amount,

            category_labels=category_labels,
            category_amounts=category_amounts,

            paid_amount=paid_amount,
            unpaid_amount=unpaid_amount,

            monthly_labels=monthly_labels,
            monthly_amounts=monthly_amounts
        )

    finally:
        cursor.close()
        connection.close()

@app.route("/admin/export-expenses")
@login_required("admin")
def export_expenses_csv():

    connection = get_db_connection()

    if connection is None:
        return "Database connection failed!"

    cursor = connection.cursor(dictionary=True)

    try:

        cursor.execute("""
            SELECT
                e.expense_id,
                u.name AS employee_name,
                u.employee_id,
                u.department,
                c.category_name,
                e.expense_date,
                e.purpose,
                e.amount,
                e.status,
                e.manager_remarks,
                COALESCE(r.payment_status, 'Unpaid')
                    AS payment_status,
                r.payment_date
            FROM expenses e
            JOIN users u
                ON e.user_id = u.user_id
            JOIN categories c
                ON e.category_id = c.category_id
            LEFT JOIN reimbursements r
                ON e.expense_id = r.expense_id
            ORDER BY e.created_at DESC
        """)

        records = cursor.fetchall()

        df = pd.DataFrame(records)

        # Create CSV file in memory
        csv_file = io.BytesIO()

        csv_file.write(
            df.to_csv(index=False).encode("utf-8-sig")
        )

        csv_file.seek(0)

        return send_file(
            csv_file,
            mimetype="text/csv",
            as_attachment=True,
            download_name="expense_report.csv"
        )

    finally:
        cursor.close()
        connection.close()
if __name__ == "__main__":
    app.run(debug=True)
