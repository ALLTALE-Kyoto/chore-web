from __future__ import annotations

import os
import socket
import uuid
from datetime import datetime
from functools import wraps
from pathlib import Path

from flask import Flask, flash, redirect, render_template, request, session, url_for
from flask_sqlalchemy import SQLAlchemy
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import joinedload
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename


BASE_DIR = Path(__file__).resolve().parent
UPLOAD_DIR = BASE_DIR / "static" / "uploads"
DEFAULT_SQLITE_URL = f"sqlite:///{(BASE_DIR / 'family_tasks.db').as_posix()}"
ALLOWED_EXTENSIONS = {"png", "jpg", "jpeg", "gif", "webp", "heic"}


def database_url() -> str:
    raw_url = os.environ.get("DATABASE_URL") or os.environ.get("MYSQL_URL") or DEFAULT_SQLITE_URL
    if raw_url.startswith("mysql://"):
        return raw_url.replace("mysql://", "mysql+pymysql://", 1)
    return raw_url


app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", "dev-secret-key-change-me")
app.config["MAX_CONTENT_LENGTH"] = 10 * 1024 * 1024
app.config["SQLALCHEMY_DATABASE_URI"] = database_url()
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
app.config["SQLALCHEMY_ENGINE_OPTIONS"] = {"pool_pre_ping": True}

db = SQLAlchemy(app)


class User(db.Model):
    __tablename__ = "users"

    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(120), nullable=False)
    email = db.Column(db.String(255), nullable=False, unique=True)
    password_hash = db.Column(db.String(255), nullable=False)
    role = db.Column(db.String(20), nullable=False)
    family_code = db.Column(db.String(20), nullable=False, index=True)
    created_at = db.Column(db.DateTime, nullable=False, default=datetime.utcnow)

    tasks_created = db.relationship(
        "Task",
        back_populates="created_by",
        foreign_keys="Task.created_by_id",
        lazy="dynamic",
    )
    tasks_assigned = db.relationship(
        "Task",
        back_populates="assigned_child",
        foreign_keys="Task.assigned_to_id",
        lazy="dynamic",
    )
    submissions = db.relationship("Submission", back_populates="user", foreign_keys="Submission.user_id")
    reviews = db.relationship("Submission", back_populates="reviewer", foreign_keys="Submission.reviewed_by_id")


class Task(db.Model):
    __tablename__ = "tasks"

    id = db.Column(db.Integer, primary_key=True)
    title = db.Column(db.String(160), nullable=False)
    details = db.Column(db.Text, nullable=False)
    assigned_to_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    created_by_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    status = db.Column(db.String(20), nullable=False, default="open")
    created_at = db.Column(db.DateTime, nullable=False, default=datetime.utcnow)

    assigned_child = db.relationship("User", foreign_keys=[assigned_to_id], back_populates="tasks_assigned")
    created_by = db.relationship("User", foreign_keys=[created_by_id], back_populates="tasks_created")
    submissions = db.relationship("Submission", back_populates="task", cascade="all, delete-orphan")


class Submission(db.Model):
    __tablename__ = "submissions"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    task_id = db.Column(db.Integer, db.ForeignKey("tasks.id"))
    image_path = db.Column(db.String(255), nullable=False)
    caption = db.Column(db.String(255), nullable=False)
    review_status = db.Column(db.String(20), nullable=False, default="pending")
    review_notes = db.Column(db.Text, nullable=False, default="")
    reviewed_by_id = db.Column(db.Integer, db.ForeignKey("users.id"))
    created_at = db.Column(db.DateTime, nullable=False, default=datetime.utcnow)
    reviewed_at = db.Column(db.DateTime)

    user = db.relationship("User", foreign_keys=[user_id], back_populates="submissions")
    task = db.relationship("Task", back_populates="submissions")
    reviewer = db.relationship("User", foreign_keys=[reviewed_by_id], back_populates="reviews")


def ensure_directories() -> None:
    UPLOAD_DIR.mkdir(parents=True, exist_ok=True)


def init_db() -> None:
    with app.app_context():
        db.create_all()


def allowed_file(filename: str) -> bool:
    return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS


def current_user() -> User | None:
    user_id = session.get("user_id")
    if not user_id:
        return None
    return db.session.get(User, user_id)


@app.context_processor
def inject_user() -> dict[str, object]:
    return {"current_user": current_user()}


def login_required(view):
    @wraps(view)
    def wrapped_view(**kwargs):
        if current_user() is None:
            flash("Please sign in to continue.", "warning")
            return redirect(url_for("login"))
        return view(**kwargs)

    return wrapped_view


def role_required(*roles: str):
    def decorator(view):
        @wraps(view)
        def wrapped_view(**kwargs):
            user = current_user()
            if user is None:
                flash("Please sign in to continue.", "warning")
                return redirect(url_for("login"))
            if user.role not in roles:
                flash("You do not have permission to access that page.", "danger")
                return redirect(url_for("dashboard"))
            return view(**kwargs)

        return wrapped_view

    return decorator


def family_members_for(user: User) -> list[User]:
    return (
        User.query.filter_by(family_code=user.family_code)
        .order_by(User.role.asc(), User.name.asc())
        .all()
    )


def task_is_visible_to(task: Task, user: User) -> bool:
    if user.role == "parent":
        return task.created_by.family_code == user.family_code
    return task.assigned_to_id == user.id


def task_for_user(task_id: int, user: User) -> Task | None:
    task = (
        Task.query.options(
            joinedload(Task.assigned_child),
            joinedload(Task.created_by),
            joinedload(Task.submissions).joinedload(Submission.user),
            joinedload(Task.submissions).joinedload(Submission.reviewer),
        )
        .filter_by(id=task_id)
        .first()
    )
    if task is None or not task_is_visible_to(task, user):
        return None
    return task


def submission_visible_to(submission: Submission, user: User) -> bool:
    return user.role == "parent" and submission.user.family_code == user.family_code


def get_lan_ip() -> str:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.connect(("192.168.1.1", 80))
            return sock.getsockname()[0]
    except OSError:
        return "127.0.0.1"


@app.route("/")
def index():
    if current_user():
        return redirect(url_for("dashboard"))
    return render_template("index.html")


@app.route("/register", methods=("GET", "POST"))
def register():
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        role = request.form.get("role", "")
        family_code = request.form.get("family_code", "").strip().upper()

        if not name or not email or not password or role not in {"parent", "child"}:
            flash("Please complete all required fields.", "danger")
            return render_template("register.html")

        if role == "parent" and not family_code:
            family_code = uuid.uuid4().hex[:8].upper()

        if role == "child" and not family_code:
            flash("Children must join with a family code created by a parent.", "danger")
            return render_template("register.html")

        if role == "child":
            parent_exists = User.query.filter_by(family_code=family_code, role="parent").first()
            if parent_exists is None:
                flash("That family code was not found. Ask your parent to create the family first.", "danger")
                return render_template("register.html")

        user = User(
            name=name,
            email=email,
            password_hash=generate_password_hash(password),
            role=role,
            family_code=family_code,
        )
        db.session.add(user)
        try:
            db.session.commit()
        except IntegrityError:
            db.session.rollback()
            flash("That email is already registered.", "danger")
            return render_template("register.html")

        session["user_id"] = user.id
        flash("Account created successfully.", "success")
        return redirect(url_for("dashboard"))

    return render_template("register.html")


@app.route("/login", methods=("GET", "POST"))
def login():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        user = User.query.filter_by(email=email).first()

        if user is None or not check_password_hash(user.password_hash, password):
            flash("Incorrect email or password.", "danger")
            return render_template("login.html")

        session["user_id"] = user.id
        flash("Welcome back.", "success")
        return redirect(url_for("dashboard"))

    return render_template("login.html")


@app.route("/logout", methods=("POST",))
def logout():
    session.clear()
    flash("You have been signed out.", "success")
    return redirect(url_for("index"))


@app.route("/dashboard")
@login_required
def dashboard():
    user = current_user()
    family_members = family_members_for(user)

    if user.role == "parent":
        tasks = (
            Task.query.options(joinedload(Task.assigned_child))
            .filter_by(created_by_id=user.id)
            .order_by(Task.created_at.desc())
            .all()
        )
        submissions = (
            Submission.query.join(User, Submission.user_id == User.id)
            .options(joinedload(Submission.user), joinedload(Submission.task))
            .filter(User.family_code == user.family_code)
            .order_by(Submission.created_at.desc())
            .limit(6)
            .all()
        )
    else:
        tasks = (
            Task.query.options(joinedload(Task.created_by))
            .filter_by(assigned_to_id=user.id)
            .order_by(Task.created_at.desc())
            .all()
        )
        submissions = (
            Submission.query.options(joinedload(Submission.task))
            .filter_by(user_id=user.id)
            .order_by(Submission.created_at.desc())
            .limit(6)
            .all()
        )

    return render_template(
        "dashboard.html",
        family_members=family_members,
        tasks=tasks,
        submissions=submissions,
    )


@app.route("/tasks/new", methods=("GET", "POST"))
@role_required("parent")
def create_task():
    user = current_user()
    children = User.query.filter_by(family_code=user.family_code, role="child").order_by(User.name.asc()).all()

    if request.method == "POST":
        title = request.form.get("title", "").strip()
        details = request.form.get("details", "").strip()
        assigned_to = request.form.get("assigned_to", "").strip()

        if not title or not details or not assigned_to:
            flash("Please complete all task fields.", "danger")
            return render_template("create_task.html", children=children)

        assignee = User.query.filter_by(id=assigned_to, family_code=user.family_code, role="child").first()
        if assignee is None:
            flash("Please choose a valid child in your family.", "danger")
            return render_template("create_task.html", children=children)

        task = Task(title=title, details=details, assigned_to_id=assignee.id, created_by_id=user.id)
        db.session.add(task)
        db.session.commit()
        flash("Volunteer task assigned.", "success")
        return redirect(url_for("task_detail", task_id=task.id))

    return render_template("create_task.html", children=children)


@app.route("/tasks/<int:task_id>")
@login_required
def task_detail(task_id: int):
    user = current_user()
    task = task_for_user(task_id, user)
    if task is None:
        flash("Task not found.", "danger")
        return redirect(url_for("dashboard"))
    return render_template("task_detail.html", task=task)


@app.route("/submissions/new", methods=("GET", "POST"))
@login_required
def create_submission():
    user = current_user()
    selected_task_id = request.args.get("task_id", "").strip()

    if user.role == "parent":
        tasks = (
            Task.query.join(User, Task.assigned_to_id == User.id)
            .filter(User.family_code == user.family_code)
            .order_by(Task.created_at.desc())
            .all()
        )
    else:
        tasks = Task.query.filter_by(assigned_to_id=user.id).order_by(Task.created_at.desc()).all()

    if request.method == "POST":
        caption = request.form.get("caption", "").strip()
        task_id = request.form.get("task_id", "").strip()
        image = request.files.get("image")

        if not caption or image is None or image.filename == "":
            flash("A caption and image are required.", "danger")
            return render_template("create_submission.html", tasks=tasks, selected_task_id=selected_task_id)

        if not allowed_file(image.filename):
            flash("Please upload a supported image file.", "danger")
            return render_template("create_submission.html", tasks=tasks, selected_task_id=selected_task_id)

        selected_task = None
        if task_id:
            selected_task = Task.query.options(joinedload(Task.assigned_child), joinedload(Task.created_by)).filter_by(id=task_id).first()
            if selected_task is None or not task_is_visible_to(selected_task, user):
                flash("That task is not available for this submission.", "danger")
                return render_template("create_submission.html", tasks=tasks, selected_task_id=selected_task_id)

        file_extension = image.filename.rsplit(".", 1)[1].lower()
        stored_name = secure_filename(f"{uuid.uuid4().hex}.{file_extension}")
        image.save(UPLOAD_DIR / stored_name)

        submission = Submission(
            user_id=user.id,
            task_id=selected_task.id if selected_task else None,
            image_path=stored_name,
            caption=caption,
        )
        db.session.add(submission)

        if selected_task is not None:
            selected_task.status = "submitted"

        db.session.commit()
        flash("Image submission uploaded.", "success")

        if selected_task is not None:
            return redirect(url_for("task_detail", task_id=selected_task.id))
        return redirect(url_for("dashboard"))

    return render_template("create_submission.html", tasks=tasks, selected_task_id=selected_task_id)


@app.route("/reviews")
@role_required("parent")
def review_queue():
    user = current_user()
    submissions = (
        Submission.query.join(User, Submission.user_id == User.id)
        .options(joinedload(Submission.user), joinedload(Submission.task))
        .filter(User.family_code == user.family_code)
        .order_by(Submission.created_at.desc())
        .all()
    )
    return render_template("review_queue.html", submissions=submissions)


@app.route("/reviews/<int:submission_id>", methods=("POST",))
@role_required("parent")
def update_review(submission_id: int):
    user = current_user()
    status = request.form.get("review_status", "")
    notes = request.form.get("review_notes", "").strip()

    if status not in {"approved", "needs_changes"}:
        flash("Please choose a valid review status.", "danger")
        return redirect(url_for("review_queue"))

    submission = (
        Submission.query.options(joinedload(Submission.user), joinedload(Submission.task))
        .filter_by(id=submission_id)
        .first()
    )
    if submission is None or not submission_visible_to(submission, user):
        flash("Submission not found.", "danger")
        return redirect(url_for("review_queue"))

    submission.review_status = status
    submission.review_notes = notes
    submission.reviewed_by_id = user.id
    submission.reviewed_at = datetime.utcnow()

    if submission.task is not None:
        submission.task.status = "reviewed" if status == "approved" else "open"

    db.session.commit()
    flash("Review updated.", "success")

    if submission.task_id:
        return redirect(url_for("task_detail", task_id=submission.task_id))
    return redirect(url_for("review_queue"))


@app.route("/family")
@login_required
def family():
    user = current_user()
    return render_template("family.html", members=family_members_for(user))


ensure_directories()
init_db()


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "5000"))
    host = os.environ.get("HOST", "0.0.0.0")
    lan_ip = get_lan_ip()

    print(f"Local URL: http://127.0.0.1:{port}")
    print(f"Phone URL on same Wi-Fi: http://{lan_ip}:{port}")

    app.run(host=host, port=port, debug=True)
