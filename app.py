import hashlib
import os
import secrets
from functools import wraps

import psycopg
from dotenv import load_dotenv
from flask import Flask, flash, g, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

from db import close_db, get_db
import uuid
from decimal import Decimal, InvalidOperation
from flask import abort  # add abort to your existing `from flask import ...` line
from werkzeug.utils import secure_filename


load_dotenv()

app = Flask(__name__)
app.secret_key = os.getenv("FLASK_SECRET_KEY", "dev-secret")
app.teardown_appcontext(close_db)

UPLOAD_FOLDER = os.path.join(app.root_path, "static", "uploads")
ALLOWED_EXTENSIONS = {"png", "jpg", "jpeg", "webp"}
app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024  # 5 MB max total upload
os.makedirs(UPLOAD_FOLDER, exist_ok=True)


def allowed_file(filename: str) -> bool:
    return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS
# ============================================================
# HELPERS: Session Loading, Route Protection & OTP Generation
# ============================================================
@app.before_request
def load_logged_in_user():
    """Load current user and unread message count into g for every request."""
    user_id = session.get("user_id")
    g.unread_count = 0
    if user_id is None:
        g.user = None
        return

    conn = get_db()
    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT user_id, user_name, full_name, email, role, is_verified, is_active
            FROM users
            WHERE user_id = %s;
            """,
            (user_id,),
        )
        user = cur.fetchone()

        if user is None or not user["is_active"]:
            session.clear()
            g.user = None
            return

        g.user = user

        # Count unread messages sent by other students in the user's conversations
        cur.execute(
            """
            SELECT COUNT(*) AS cnt
            FROM messages m
            JOIN conversations c ON m.conversation_id = c.conversation_id
            JOIN listings l ON c.listing_id = l.listing_id
            WHERE (c.buyer_id = %s OR l.seller_id = %s)
              AND m.sender_id <> %s
              AND m.is_read = FALSE;
            """,
            (user_id, user_id, user_id),
        )
        g.unread_count = cur.fetchone()["cnt"]


def login_required(view):
    """Decorator to block unauthenticated or unverified users from protected routes."""
    @wraps(view)
    def wrapped_view(**kwargs):
        if g.user is None:
            flash("Please log in to continue.", "error")
            return redirect(url_for("login"))
        if not g.user["is_verified"]:
            session["pending_verify_user_id"] = g.user["user_id"]
            flash("Please verify your university email first.", "error")
            return redirect(url_for("verify_otp"))
        return view(**kwargs)
    return wrapped_view


def hash_otp(code: str) -> str:
    return hashlib.sha256(code.encode("utf-8")).hexdigest()


def issue_otp(cur, user_id: int, email: str) -> str:
    """Invalidate older unused OTPs for this user and insert a fresh 6-digit hashed OTP."""
    cur.execute(
        "UPDATE email_otps SET is_used = TRUE WHERE user_id = %s AND is_used = FALSE;",
        (user_id,),
    )
    otp_code = f"{secrets.randbelow(1_000_000):06d}"
    cur.execute(
        """
        INSERT INTO email_otps (user_id, otp_hash, expires_at)
        VALUES (%s, %s, CURRENT_TIMESTAMP + INTERVAL '10 minutes');
        """,
        (user_id, hash_otp(otp_code)),
    )
    # Dev delivery: printed straight to your Flask terminal
    print("\n" + "=" * 50)
    print(f"[IUST MARKETPLACE OTP] To: {email} | Code: {otp_code} (expires in 10 min)")
    print("=" * 50 + "\n", flush=True)
    return otp_code


# ============================================================
# HOMEPAGE
# ============================================================
@app.route("/")
def index():
    search_query = request.args.get("q", "").strip()
    selected_category = request.args.get("category", "").strip()
    show_sold = request.args.get("show_sold") == "1"

    conn = get_db()
    with conn.cursor() as cur:
        cur.execute("""
            SELECT category_id, category_name, parent_category_id
            FROM categories
            ORDER BY parent_category_id NULLS FIRST, category_name;
        """)
        categories = cur.fetchall()

        if show_sold:
            sql = """
                SELECT *
                FROM v_listing_cards
                WHERE status <> 'REMOVED'
            """
        else:
            sql = """
                SELECT *
                FROM v_listing_cards
                WHERE status IN ('AVAILABLE', 'RESERVED')
            """
        params = []

        if search_query:
            sql += " AND (title ILIKE %s OR description ILIKE %s)"
            like_pattern = f"%{search_query}%"
            params.extend([like_pattern, like_pattern])

        if selected_category.isdigit():
            sql += """
                AND (
                    category_id = %s
                    OR category_id IN (
                        SELECT category_id FROM categories WHERE parent_category_id = %s
                    )
                )
            """
            cat_id = int(selected_category)
            params.extend([cat_id, cat_id])

        sql += """
            ORDER BY
                CASE status
                    WHEN 'AVAILABLE' THEN 1
                    WHEN 'RESERVED' THEN 2
                    ELSE 3
                END,
                created_at DESC;
        """

        cur.execute(sql, params)
        listings = cur.fetchall()

    return render_template(
        "index.html",
        listings=listings,
        categories=categories,
        search_query=search_query,
        selected_category=selected_category,
        show_sold=show_sold,
    )


# ============================================================
# AUTH ROUTES: Register, OTP Verify, Resend, Login, Logout
# ============================================================
@app.route("/register", methods=["GET", "POST"])
def register():
    if g.user:
        return redirect(url_for("index"))

    if request.method == "POST":
        full_name = request.form.get("full_name", "")
        user_name = request.form.get("user_name", "")
        email = request.form.get("email", "")
        # Convert blank phone input to None so SQL stores NULL (allowed by UNIQUE)
        phone = request.form.get("phone", "").strip() or None
        password = request.form.get("password", "")

        if len(password) < 6:
            flash("Password must be at least 6 characters long.", "error")
            return render_template("register.html", form=request.form)

        password_hash = generate_password_hash(password)
        conn = get_db()

        try:
            with conn.transaction():
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        INSERT INTO users (user_name, full_name, email, phone, password_hash)
                        VALUES (%s, %s, %s, %s, %s)
                        RETURNING user_id, email;
                        """,
                        (user_name, full_name, email, phone, password_hash),
                    )
                    new_user = cur.fetchone()
                    issue_otp(cur, new_user["user_id"], new_user["email"])

            session["pending_verify_user_id"] = new_user["user_id"]
            flash("Account created! Enter the 6-digit OTP printed in your server terminal.", "success")
            return redirect(url_for("verify_otp"))

        except psycopg.errors.CheckViolation as e:
            if e.diag.constraint_name == "chk_iust_email":
                flash("Only @iust.ac.in or @islamicuniversity.edu.in emails are allowed.", "error")
            else:
                flash(f"Invalid input: {e.diag.message_primary}", "error")
        except psycopg.errors.UniqueViolation as e:
            cname = e.diag.constraint_name or ""
            if "email" in cname:
                flash("An account with this university email already exists.", "error")
            elif "user_name" in cname:
                flash("That username is already taken.", "error")
            elif "phone" in cname:
                flash("That phone number is already registered.", "error")
            else:
                flash("Duplicate account details.", "error")
        except psycopg.errors.RaiseException as e:
            # Catches RAISE EXCEPTION messages from your PL/pgSQL triggers
            flash(e.diag.message_primary, "error")

        return render_template("register.html", form=request.form)

    return render_template("register.html", form={})


@app.route("/verify-otp", methods=["GET", "POST"])
def verify_otp():
    user_id = session.get("pending_verify_user_id")
    if not user_id:
        flash("No pending verification found. Please log in or sign up.", "error")
        return redirect(url_for("login"))

    conn = get_db()
    with conn.cursor() as cur:
        cur.execute("SELECT user_id, email, is_verified FROM users WHERE user_id = %s;", (user_id,))
        target_user = cur.fetchone()

    if not target_user:
        session.pop("pending_verify_user_id", None)
        return redirect(url_for("register"))

    if target_user["is_verified"]:
        session.pop("pending_verify_user_id", None)
        flash("Your email is already verified. Please log in.", "success")
        return redirect(url_for("login"))

    if request.method == "POST":
        otp_input = request.form.get("otp", "").strip()
        if len(otp_input) != 6 or not otp_input.isdigit():
            flash("Please enter a valid 6-digit numeric OTP.", "error")
            return render_template("verify_otp.html", email=target_user["email"])

        with conn.transaction():
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT otp_id
                    FROM email_otps
                    WHERE user_id = %s
                      AND otp_hash = %s
                      AND is_used = FALSE
                      AND expires_at > CURRENT_TIMESTAMP
                    ORDER BY created_at DESC
                    LIMIT 1;
                    """,
                    (user_id, hash_otp(otp_input)),
                )
                valid_otp = cur.fetchone()

                if not valid_otp:
                    flash("Invalid or expired OTP. Please try again or request a new code.", "error")
                    return render_template("verify_otp.html", email=target_user["email"])

                # Both updates commit atomically
                cur.execute("UPDATE email_otps SET is_used = TRUE WHERE otp_id = %s;", (valid_otp["otp_id"],))
                cur.execute("UPDATE users SET is_verified = TRUE WHERE user_id = %s;", (user_id,))

        session.pop("pending_verify_user_id", None)
        session["user_id"] = user_id
        flash("University email verified! You are now logged in.", "success")
        return redirect(url_for("index"))

    return render_template("verify_otp.html", email=target_user["email"])


@app.route("/resend-otp", methods=["POST"])
def resend_otp():
    user_id = session.get("pending_verify_user_id")
    if not user_id:
        return redirect(url_for("login"))

    conn = get_db()
    with conn.transaction():
        with conn.cursor() as cur:
            cur.execute("SELECT email, is_verified FROM users WHERE user_id = %s;", (user_id,))
            user = cur.fetchone()
            if user and not user["is_verified"]:
                issue_otp(cur, user_id, user["email"])

    flash("A new 6-digit OTP has been generated (check your server terminal).", "success")
    return redirect(url_for("verify_otp"))


@app.route("/login", methods=["GET", "POST"])
def login():
    if g.user:
        return redirect(url_for("index"))

    if request.method == "POST":
        identifier = request.form.get("identifier", "").strip().lower()
        password = request.form.get("password", "")

        conn = get_db()
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT user_id, user_name, email, password_hash, is_verified, is_active
                FROM users
                WHERE email = %s OR user_name = %s;
                """,
                (identifier, identifier),
            )
            user = cur.fetchone()

        if not user or not check_password_hash(user["password_hash"], password):
            flash("Invalid username/email or password.", "error")
            return render_template("login.html", identifier=identifier)

        if not user["is_active"]:
            flash("This account has been deactivated.", "error")
            return render_template("login.html", identifier=identifier)

        if not user["is_verified"]:
            with conn.transaction():
                with conn.cursor() as cur:
                    issue_otp(cur, user["user_id"], user["email"])
            session["pending_verify_user_id"] = user["user_id"]
            flash("Your email is not verified yet. A fresh OTP was printed in your terminal.", "error")
            return redirect(url_for("verify_otp"))

        session.clear()
        session["user_id"] = user["user_id"]
        flash(f"Welcome back, @{user['user_name']}!", "success")
        return redirect(url_for("index"))

    return render_template("login.html", identifier="")


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    flash("You have been logged out.", "success")
    return redirect(url_for("index"))

# ============================================================
# LISTING ROUTES: Create, Detail View, Soft-Remove
# ============================================================
@app.route("/listings/new", methods=["GET", "POST"])
@login_required
def new_listing():
    conn = get_db()
    with conn.cursor() as cur:
        cur.execute("""
            SELECT category_id, category_name, parent_category_id
            FROM categories
            ORDER BY parent_category_id NULLS FIRST, category_name;
        """)
        categories = cur.fetchall()

    if request.method == "POST":
        title = request.form.get("title", "").strip()
        description = request.form.get("description", "").strip()
        category_id = request.form.get("category_id", "").strip()
        listing_type = request.form.get("listing_type", "SALE").strip()
        item_condition = request.form.get("item_condition", "").strip() or None
        price_raw = request.form.get("price", "").strip()

        # Services do not have a physical condition
        if listing_type == "SERVICE":
            item_condition = None

        # Basic validation before touching disk or PostgreSQL
        if not title or not description or not category_id.isdigit():
            flash("Title, description, and category are required.", "error")
            return render_template("new_listing.html", categories=categories, form=request.form)

        try:
            price = Decimal(price_raw)
            if price < 0:
                raise InvalidOperation
        except InvalidOperation:
            flash("Price must be a valid number (0 or higher).", "error")
            return render_template("new_listing.html", categories=categories, form=request.form)

        # Validate uploaded files (optional, up to 4 photos)
        uploaded_files = [f for f in request.files.getlist("images") if f and f.filename]
        if len(uploaded_files) > 4:
            flash("You can upload at most 4 images per listing.", "error")
            return render_template("new_listing.html", categories=categories, form=request.form)

        for f in uploaded_files:
            if not allowed_file(f.filename):
                flash(f"Unsupported file type: {f.filename}. Use PNG, JPG, JPEG, or WEBP.", "error")
                return render_template("new_listing.html", categories=categories, form=request.form)

        saved_disk_paths = []
        try:
            with conn.transaction():
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        INSERT INTO listings
                            (seller_id, category_id, title, description, price, item_condition, listing_type)
                        VALUES (%s, %s, %s, %s, %s, %s, %s)
                        RETURNING listing_id;
                        """,
                        (
                            g.user["user_id"],
                            int(category_id),
                            title,
                            description,
                            price,
                            item_condition,
                            listing_type,
                        ),
                    )
                    listing_id = cur.fetchone()["listing_id"]

                    for idx, file in enumerate(uploaded_files):
                        safe_name = secure_filename(file.filename)
                        ext = safe_name.rsplit(".", 1)[1].lower()
                        unique_name = f"{uuid.uuid4().hex}.{ext}"
                        disk_path = os.path.join(UPLOAD_FOLDER, unique_name)
                        file.save(disk_path)
                        saved_disk_paths.append(disk_path)

                        # First photo becomes primary (satisfies uq_one_primary_image)
                        cur.execute(
                            """
                            INSERT INTO images (listing_id, image_url, is_primary)
                            VALUES (%s, %s, %s);
                            """,
                            (listing_id, f"/static/uploads/{unique_name}", idx == 0),
                        )

            flash("Listing published!", "success")
            return redirect(url_for("listing_detail", listing_id=listing_id))

        except (psycopg.errors.CheckViolation, psycopg.errors.RaiseException) as e:
            # Roll back any files saved to disk if PostgreSQL rejected the transaction
            for path in saved_disk_paths:
                if os.path.exists(path):
                    os.remove(path)
            flash(f"Could not create listing: {e.diag.message_primary}", "error")
            return render_template("new_listing.html", categories=categories, form=request.form)

    return render_template("new_listing.html", categories=categories, form={})


@app.route("/listing/<int:listing_id>")
def listing_detail(listing_id):
    conn = get_db()
    with conn.cursor() as cur:
        cur.execute("SELECT * FROM v_listing_cards WHERE listing_id = %s;", (listing_id,))
        listing = cur.fetchone()

        if not listing:
            abort(404)

        is_seller = g.user is not None and g.user["user_id"] == listing["seller_id"]
        if listing["status"] == "REMOVED" and not is_seller:
            abort(404)

        cur.execute(
            """
            SELECT image_id, image_url, is_primary
            FROM images
            WHERE listing_id = %s
            ORDER BY is_primary DESC, image_id ASC;
            """,
            (listing_id,),
        )
        images = cur.fetchall()

        cur.execute("SELECT * FROM v_user_ratings WHERE user_id = %s;", (listing["seller_id"],))
        seller_rating = cur.fetchone()

        # Fetch offer context for the logged-in user
        my_offers = []
        pending_offer_count = 0
        if g.user and is_seller:
            cur.execute(
                "SELECT COUNT(*) AS cnt FROM offers WHERE listing_id = %s AND status = 'PENDING';",
                (listing_id,),
            )
            pending_offer_count = cur.fetchone()["cnt"]
        elif g.user:
            cur.execute(
                """
                SELECT offer_id, offered_price, status, created_at
                FROM offers
                WHERE listing_id = %s AND buyer_id = %s
                ORDER BY created_at DESC;
                """,
                (listing_id, g.user["user_id"]),
            )
            my_offers = cur.fetchall()

    return render_template(
        "listing_detail.html",
        listing=listing,
        images=images,
        seller_rating=seller_rating,
        is_seller=is_seller,
        my_offers=my_offers,
        pending_offer_count=pending_offer_count,
    )


@app.route("/listing/<int:listing_id>/remove", methods=["POST"])
@login_required
def remove_listing(listing_id):
    conn = get_db()
    with conn.cursor() as cur:
        # Only the owner can remove an item, and only while it is still AVAILABLE
        cur.execute(
            """
            UPDATE listings
            SET status = 'REMOVED'
            WHERE listing_id = %s
              AND seller_id = %s
              AND status = 'AVAILABLE'
            RETURNING listing_id;
            """,
            (listing_id, g.user["user_id"]),
        )
        updated = cur.fetchone()

    if not updated:
        flash("Only AVAILABLE listings you own can be removed.", "error")
        return redirect(url_for("listing_detail", listing_id=listing_id))

    flash("Listing removed from the marketplace.", "success")
    return redirect(url_for("index"))

# ============================================================
# OFFERS, DASHBOARD & ACID ORDER ROUTES
# ============================================================
@app.route("/listing/<int:listing_id>/offers", methods=["POST"])
@login_required
def make_offer(listing_id):
    price_raw = request.form.get("offered_price", "").strip()
    try:
        offered_price = Decimal(price_raw)
        if offered_price < 0:
            raise InvalidOperation
    except InvalidOperation:
        flash("Offered price must be a valid number (0 or higher).", "error")
        return redirect(url_for("listing_detail", listing_id=listing_id))

    conn = get_db()
    try:
        with conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO offers (listing_id, buyer_id, offered_price)
                VALUES (%s, %s, %s);
                """,
                (listing_id, g.user["user_id"], offered_price),
            )
        flash("Offer submitted! Track its status in your Dashboard.", "success")
    except (psycopg.errors.RaiseException, psycopg.errors.CheckViolation) as e:
        # Catches trg_no_self_offer, trg_offers_require_available_listing, etc.
        flash(e.diag.message_primary, "error")

    return redirect(url_for("listing_detail", listing_id=listing_id))


@app.route("/dashboard")
@login_required
def dashboard():
    uid = g.user["user_id"]
    conn = get_db()

    with conn.cursor() as cur:
        # 1. All orders where the user is either the buyer or the seller
        cur.execute(
            """
            SELECT
                o.order_id,
                o.payment_method,
                o.meetup_location,
                o.status,
                o.created_at,
                o.completed_at,
                ofr.offered_price,
                ofr.buyer_id,
                l.listing_id,
                l.title AS listing_title,
                l.seller_id,
                buyer.user_name AS buyer_username,
                buyer.full_name AS buyer_name,
                seller.user_name AS seller_username,
                seller.full_name AS seller_name,
                r.review_id AS my_review_id,
                r.rating AS my_rating
            FROM orders o
            JOIN offers ofr ON o.offer_id = ofr.offer_id
            JOIN listings l ON ofr.listing_id = l.listing_id
            JOIN users buyer ON ofr.buyer_id = buyer.user_id
            JOIN users seller ON l.seller_id = seller.user_id
            LEFT JOIN reviews r
                ON r.order_id = o.order_id
               AND r.reviewer_id = %s
            WHERE ofr.buyer_id = %s OR l.seller_id = %s
            ORDER BY
                CASE o.status WHEN 'IN_PROGRESS' THEN 1 ELSE 2 END,
                o.created_at DESC;
            """,
            (uid, uid, uid),
        )
        my_orders = cur.fetchall()

        # 2. Offers received on the current user's listings
        cur.execute(
            """
            SELECT
                ofr.offer_id,
                ofr.offered_price,
                ofr.status,
                ofr.created_at,
                l.listing_id,
                l.title AS listing_title,
                l.price AS asking_price,
                l.status AS listing_status,
                buyer.user_name AS buyer_username,
                buyer.full_name AS buyer_name
            FROM offers ofr
            JOIN listings l ON ofr.listing_id = l.listing_id
            JOIN users buyer ON ofr.buyer_id = buyer.user_id
            WHERE l.seller_id = %s
            ORDER BY
                CASE ofr.status WHEN 'PENDING' THEN 1 WHEN 'ACCEPTED' THEN 2 ELSE 3 END,
                ofr.created_at DESC;
            """,
            (uid,),
        )
        incoming_offers = cur.fetchall()

        # 3. Offers sent by the current user to other sellers
        cur.execute(
            """
            SELECT
                ofr.offer_id,
                ofr.offered_price,
                ofr.status,
                ofr.created_at,
                l.listing_id,
                l.title AS listing_title,
                l.price AS asking_price,
                l.status AS listing_status,
                seller.user_name AS seller_username
            FROM offers ofr
            JOIN listings l ON ofr.listing_id = l.listing_id
            JOIN users seller ON l.seller_id = seller.user_id
            WHERE ofr.buyer_id = %s
            ORDER BY
                CASE ofr.status WHEN 'PENDING' THEN 1 WHEN 'ACCEPTED' THEN 2 ELSE 3 END,
                ofr.created_at DESC;
            """,
            (uid,),
        )
        sent_offers = cur.fetchall()

        # 4. Listings created by the current user
        cur.execute(
            """
            SELECT *
            FROM v_listing_cards
            WHERE seller_id = %s
            ORDER BY created_at DESC;
            """,
            (uid,),
        )
        my_listings = cur.fetchall()

    return render_template(
        "dashboard.html",
        my_orders=my_orders,
        incoming_offers=incoming_offers,
        sent_offers=sent_offers,
        my_listings=my_listings,
    )


@app.route("/offers/<int:offer_id>/accept", methods=["POST"])
@login_required
def accept_offer(offer_id):
    payment_method = request.form.get("payment_method", "CASH").strip()
    meetup_location = request.form.get("meetup_location", "").strip() or None

    conn = get_db()
    try:
        # Single ACID transaction: lock rows -> accept offer -> reserve listing -> create order
        with conn.transaction():
            with conn.cursor() as cur:
                # FOR UPDATE locks both rows so two concurrent clicks cannot double-accept
                cur.execute(
                    """
                    SELECT
                        ofr.offer_id,
                        ofr.listing_id,
                        ofr.status AS offer_status,
                        ofr.offered_price,
                        l.seller_id,
                        l.status AS listing_status
                    FROM offers ofr
                    JOIN listings l ON ofr.listing_id = l.listing_id
                    WHERE ofr.offer_id = %s
                    FOR UPDATE OF ofr, l;
                    """,
                    (offer_id,),
                )
                row = cur.fetchone()

                if not row or row["seller_id"] != g.user["user_id"]:
                    flash("Offer not found or you are not the seller.", "error")
                    return redirect(url_for("dashboard"))

                if row["listing_status"] != "AVAILABLE":
                    flash(f"Cannot accept: listing is currently {row['listing_status']}.", "error")
                    return redirect(url_for("dashboard"))

                if row["offer_status"] != "PENDING":
                    flash(f"Cannot accept: offer is already {row['offer_status']}.", "error")
                    return redirect(url_for("dashboard"))

                if row["offered_price"] == 0:
                    payment_method = "NONE"

                # Step 1: Must accept offer BEFORE inserting order (required by trg_validate_order_creation)
                cur.execute(
                    "UPDATE offers SET status = 'ACCEPTED' WHERE offer_id = %s;",
                    (offer_id,),
                )

                # Step 2: Reserve the listing so no new offers can come in
                cur.execute(
                    "UPDATE listings SET status = 'RESERVED' WHERE listing_id = %s;",
                    (row["listing_id"],),
                )

                # Step 3: Create the order record
                cur.execute(
                    """
                    INSERT INTO orders (offer_id, payment_method, meetup_location)
                    VALUES (%s, %s, %s);
                    """,
                    (offer_id, payment_method, meetup_location),
                )

        flash("Offer accepted! Listing is now RESERVED and an order has been created.", "success")

    except (psycopg.errors.UniqueViolation, psycopg.errors.CheckViolation, psycopg.errors.RaiseException) as e:
        flash(f"Could not accept offer: {e.diag.message_primary}", "error")

    return redirect(url_for("dashboard"))


@app.route("/offers/<int:offer_id>/reject", methods=["POST"])
@login_required
def reject_offer(offer_id):
    conn = get_db()
    with conn.cursor() as cur:
        cur.execute(
            """
            UPDATE offers ofr
            SET status = 'REJECTED'
            FROM listings l
            WHERE ofr.listing_id = l.listing_id
              AND ofr.offer_id = %s
              AND l.seller_id = %s
              AND ofr.status = 'PENDING'
            RETURNING ofr.offer_id;
            """,
            (offer_id, g.user["user_id"]),
        )
        updated = cur.fetchone()

    if updated:
        flash("Offer rejected.", "success")
    else:
        flash("Only PENDING offers on your own listings can be rejected.", "error")
    return redirect(url_for("dashboard"))


@app.route("/offers/<int:offer_id>/withdraw", methods=["POST"])
@login_required
def withdraw_offer(offer_id):
    conn = get_db()
    with conn.cursor() as cur:
        cur.execute(
            """
            UPDATE offers
            SET status = 'WITHDRAWN'
            WHERE offer_id = %s
              AND buyer_id = %s
              AND status = 'PENDING'
            RETURNING offer_id;
            """,
            (offer_id, g.user["user_id"]),
        )
        updated = cur.fetchone()

    if updated:
        flash("Offer withdrawn.", "success")
    else:
        flash("Only your own PENDING offers can be withdrawn.", "error")
    return redirect(request.referrer or url_for("dashboard"))


@app.route("/orders/<int:order_id>/complete", methods=["POST"])
@login_required
def complete_order(order_id):
    conn = get_db()
    try:
        with conn.cursor() as cur:
            # Trigger trg_sync_order_status automatically flips listings.status -> 'SOLD'
            cur.execute(
                """
                UPDATE orders o
                SET status = 'COMPLETED', completed_at = CURRENT_TIMESTAMP
                FROM offers ofr, listings l
                WHERE o.offer_id = ofr.offer_id
                  AND ofr.listing_id = l.listing_id
                  AND o.order_id = %s
                  AND l.seller_id = %s
                  AND o.status = 'IN_PROGRESS'
                RETURNING o.order_id;
                """,
                (order_id, g.user["user_id"]),
            )
            updated = cur.fetchone()

        if updated:
            flash("Order marked COMPLETED! Listing has been automatically marked SOLD.", "success")
        else:
            flash("Only the seller can complete an IN_PROGRESS order.", "error")
    except psycopg.errors.RaiseException as e:
        flash(e.diag.message_primary, "error")

    return redirect(url_for("dashboard"))


@app.route("/orders/<int:order_id>/cancel", methods=["POST"])
@login_required
def cancel_order(order_id):
    uid = g.user["user_id"]
    conn = get_db()
    try:
        with conn.cursor() as cur:
            # Trigger trg_sync_order_status automatically flips:
            #   offers.status   -> 'CANCELLED' (frees uq_one_accepted_offer)
            #   listings.status -> 'AVAILABLE' (back on the marketplace)
            cur.execute(
                """
                UPDATE orders o
                SET status = 'CANCELLED'
                FROM offers ofr, listings l
                WHERE o.offer_id = ofr.offer_id
                  AND ofr.listing_id = l.listing_id
                  AND o.order_id = %s
                  AND (ofr.buyer_id = %s OR l.seller_id = %s)
                  AND o.status = 'IN_PROGRESS'
                RETURNING o.order_id;
                """,
                (order_id, uid, uid),
            )
            updated = cur.fetchone()

        if updated:
            flash("Order cancelled. The listing is automatically back to AVAILABLE.", "success")
        else:
            flash("Only the buyer or seller can cancel an IN_PROGRESS order.", "error")
    except psycopg.errors.RaiseException as e:
        flash(e.diag.message_primary, "error")

    return redirect(url_for("dashboard"))

# ============================================================
# CHAT, REVIEWS & USER PROFILE ROUTES
# ============================================================
@app.route("/listing/<int:listing_id>/message", methods=["POST"])
@login_required
def start_conversation(listing_id):
    conn = get_db()
    try:
        with conn.cursor() as cur:
            # Idempotent insert: respects UNIQUE (listing_id, buyer_id)
            cur.execute(
                """
                INSERT INTO conversations (listing_id, buyer_id)
                VALUES (%s, %s)
                ON CONFLICT (listing_id, buyer_id) DO NOTHING
                RETURNING conversation_id;
                """,
                (listing_id, g.user["user_id"]),
            )
            row = cur.fetchone()

            if not row:
                cur.execute(
                    """
                    SELECT conversation_id
                    FROM conversations
                    WHERE listing_id = %s AND buyer_id = %s;
                    """,
                    (listing_id, g.user["user_id"]),
                )
                row = cur.fetchone()

        return redirect(url_for("chat", conversation_id=row["conversation_id"]))

    except psycopg.errors.RaiseException as e:
        # Catches trg_no_self_conversation or deactivated/unverified triggers
        flash(e.diag.message_primary, "error")
        return redirect(url_for("listing_detail", listing_id=listing_id))


@app.route("/inbox")
@login_required
def inbox():
    uid = g.user["user_id"]
    conn = get_db()
    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT
                c.conversation_id,
                c.listing_id,
                c.buyer_id,
                c.created_at,
                l.title AS listing_title,
                l.status AS listing_status,
                l.seller_id,
                buyer.user_name AS buyer_username,
                buyer.full_name AS buyer_name,
                seller.user_name AS seller_username,
                seller.full_name AS seller_name,
                last_msg.content AS last_message,
                last_msg.sent_at AS last_message_at,
                COALESCE(unread.cnt, 0) AS unread_count
            FROM conversations c
            JOIN listings l ON c.listing_id = l.listing_id
            JOIN users buyer ON c.buyer_id = buyer.user_id
            JOIN users seller ON l.seller_id = seller.user_id
            LEFT JOIN LATERAL (
                SELECT content, sent_at
                FROM messages
                WHERE conversation_id = c.conversation_id
                ORDER BY sent_at DESC, message_id DESC
                LIMIT 1
            ) last_msg ON TRUE
            LEFT JOIN LATERAL (
                SELECT COUNT(*) AS cnt
                FROM messages
                WHERE conversation_id = c.conversation_id
                  AND sender_id <> %s
                  AND is_read = FALSE
            ) unread ON TRUE
            WHERE c.buyer_id = %s OR l.seller_id = %s
            ORDER BY COALESCE(last_msg.sent_at, c.created_at) DESC;
            """,
            (uid, uid, uid),
        )
        conversations = cur.fetchall()

    return render_template("inbox.html", conversations=conversations)


@app.route("/chat/<int:conversation_id>", methods=["GET", "POST"])
@login_required
def chat(conversation_id):
    uid = g.user["user_id"]
    conn = get_db()

    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT
                c.conversation_id,
                c.listing_id,
                c.buyer_id,
                l.title AS listing_title,
                l.price AS listing_price,
                l.status AS listing_status,
                l.seller_id,
                buyer.user_name AS buyer_username,
                buyer.full_name AS buyer_name,
                seller.user_name AS seller_username,
                seller.full_name AS seller_name
            FROM conversations c
            JOIN listings l ON c.listing_id = l.listing_id
            JOIN users buyer ON c.buyer_id = buyer.user_id
            JOIN users seller ON l.seller_id = seller.user_id
            WHERE c.conversation_id = %s;
            """,
            (conversation_id,),
        )
        convo = cur.fetchone()

    if not convo:
        abort(404)

    if uid not in (convo["buyer_id"], convo["seller_id"]):
        flash("You do not have access to this conversation.", "error")
        return redirect(url_for("inbox"))

    if request.method == "POST":
        content = request.form.get("content", "")
        try:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO messages (conversation_id, sender_id, content)
                    VALUES (%s, %s, %s);
                    """,
                    (conversation_id, uid, content),
                )
        except psycopg.errors.RaiseException as e:
            # Catches blank messages or invalid sender from trg_validate_message_sender
            flash(e.diag.message_primary, "error")

        return redirect(url_for("chat", conversation_id=conversation_id))

    with conn.cursor() as cur:
        # Mark incoming messages as read now that the user opened the chat
        cur.execute(
            """
            UPDATE messages
            SET is_read = TRUE
            WHERE conversation_id = %s
              AND sender_id <> %s
              AND is_read = FALSE;
            """,
            (conversation_id, uid),
        )

        cur.execute(
            """
            SELECT
                m.message_id,
                m.sender_id,
                m.content,
                m.is_read,
                m.sent_at,
                u.user_name AS sender_username
            FROM messages m
            JOIN users u ON m.sender_id = u.user_id
            WHERE m.conversation_id = %s
            ORDER BY m.sent_at ASC, m.message_id ASC;
            """,
            (conversation_id,),
        )
        messages = cur.fetchall()

    # Keep navbar badge accurate on the current render
    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT COUNT(*) AS cnt
            FROM messages m
            JOIN conversations c ON m.conversation_id = c.conversation_id
            JOIN listings l ON c.listing_id = l.listing_id
            WHERE (c.buyer_id = %s OR l.seller_id = %s)
              AND m.sender_id <> %s
              AND m.is_read = FALSE;
            """,
            (uid, uid, uid),
        )
        g.unread_count = cur.fetchone()["cnt"]

    other_username = convo["seller_username"] if uid == convo["buyer_id"] else convo["buyer_username"]
    other_name = convo["seller_name"] if uid == convo["buyer_id"] else convo["buyer_name"]

    return render_template(
        "chat.html",
        convo=convo,
        messages=messages,
        other_username=other_username,
        other_name=other_name,
    )


@app.route("/orders/<int:order_id>/review", methods=["POST"])
@login_required
def submit_review(order_id):
    rating_raw = request.form.get("rating", "").strip()
    comment = request.form.get("comment", "").strip() or None

    if not rating_raw.isdigit():
        flash("Please select a star rating between 1 and 5.", "error")
        return redirect(url_for("dashboard"))

    conn = get_db()
    try:
        with conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO reviews (reviewer_id, order_id, rating, comment)
                VALUES (%s, %s, %s, %s);
                """,
                (g.user["user_id"], order_id, int(rating_raw), comment),
            )
        flash("Review submitted! It is now visible on their profile.", "success")
    except psycopg.errors.UniqueViolation:
        flash("You have already reviewed this order.", "error")
    except (psycopg.errors.CheckViolation, psycopg.errors.RaiseException) as e:
        # Catches rating range check or trg_validate_review
        flash(e.diag.message_primary, "error")

    return redirect(url_for("dashboard"))


@app.route("/user/<username>")
def user_profile(username):
    conn = get_db()
    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT
                u.user_id,
                u.user_name,
                u.full_name,
                u.is_verified,
                u.created_at,
                vr.total_reviews,
                vr.avg_rating
            FROM users u
            JOIN v_user_ratings vr ON u.user_id = vr.user_id
            WHERE u.user_name = LOWER(TRIM(%s))
              AND u.is_active = TRUE;
            """,
            (username,),
        )
        profile = cur.fetchone()

        if not profile:
            abort(404)

        # Reviews RECEIVED by this user (derived without storing reviewee_id)
        cur.execute(
            """
            SELECT
                r.review_id,
                r.rating,
                r.comment,
                r.created_at,
                o.order_id,
                o.status AS order_status,
                l.listing_id,
                l.title AS listing_title,
                reviewer.user_name AS reviewer_username,
                reviewer.full_name AS reviewer_name,
                CASE
                    WHEN r.reviewer_id = ofr.buyer_id THEN 'Buyer'
                    ELSE 'Seller'
                END AS reviewer_role
            FROM reviews r
            JOIN orders o ON r.order_id = o.order_id
            JOIN offers ofr ON o.offer_id = ofr.offer_id
            JOIN listings l ON ofr.listing_id = l.listing_id
            JOIN users reviewer ON r.reviewer_id = reviewer.user_id
            WHERE r.reviewer_id <> %s
              AND (ofr.buyer_id = %s OR l.seller_id = %s)
            ORDER BY r.created_at DESC;
            """,
            (profile["user_id"], profile["user_id"], profile["user_id"]),
        )
        reviews = cur.fetchall()

        # Non-removed listings posted by this user
        cur.execute(
            """
            SELECT *
            FROM v_listing_cards
            WHERE seller_id = %s
              AND status <> 'REMOVED'
            ORDER BY
                CASE status WHEN 'AVAILABLE' THEN 1 WHEN 'RESERVED' THEN 2 ELSE 3 END,
                created_at DESC;
            """,
            (profile["user_id"],),
        )
        listings = cur.fetchall()

    return render_template(
        "profile.html",
        profile=profile,
        reviews=reviews,
        listings=listings,
    )

if __name__ == "__main__":
    app.run(debug=True)
