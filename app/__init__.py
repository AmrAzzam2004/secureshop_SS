"""Creates the SecureShop app and switches on the protections that apply to every page."""
from flask import Flask, redirect, render_template, url_for
from flask_login import LoginManager
from flask_wtf.csrf import CSRFError, CSRFProtect
from werkzeug.exceptions import SecurityError

from config import Config
from .models import User, db

login_manager = LoginManager()
csrf = CSRFProtect()


def create_app(config_object=Config):
    app = Flask(__name__)
    app.config.from_object(config_object)

    db.init_app(app)
    csrf.init_app(app)          
    login_manager.init_app(app)
    login_manager.login_view = "auth.login"
    login_manager.login_message = "Please log in to continue."

    from .auth import bp as auth_bp           
    from .account import bp as account_bp      
    from .catalogue import bp as catalogue_bp  
    from .cart import bp as cart_bp           
    from .shop import bp as shop_bp            
    from .admin import bp as admin_bp          
    for bp in (auth_bp, account_bp, catalogue_bp, cart_bp, shop_bp, admin_bp):
        app.register_blueprint(bp)

    @app.route("/")
    def home():
        return redirect(url_for("catalogue.products"))

    # Show money stored in cents as $12.50
    @app.template_filter("money")
    def money(cents):
        return f"${cents / 100:,.2f}"

    # security headers on every response.
    @app.after_request
    def security_headers(response):
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
            "form-action 'self'; frame-ancestors 'none'; base-uri 'self'; object-src 'none'")
        response.headers["X-Frame-Options"] = "DENY"              
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "same-origin"
        response.headers["Cache-Control"] = "no-store"             # don't cache private pages
        return response

    
    def error_page(code, message):
        return render_template("error.html", code=code, message=message), code

    @app.errorhandler(CSRFError)
    def csrf_error(e):
        return error_page(400, "Your form expired or was not sent from this site. Please try again.")

  
    @app.errorhandler(SecurityError)
    def untrusted_host(e):
        return "That request was not valid.", 400, {"Content-Type": "text/plain"}

    @app.errorhandler(400)
    def bad_request(e):
        return error_page(400, "That request was not valid.")

    @app.errorhandler(403)
    def forbidden(e):
        return error_page(403, "You are not allowed to open this page.")

    @app.errorhandler(404)
    def not_found(e):
        return error_page(404, "We couldn't find that page.")

    @app.errorhandler(413)
    def too_large(e):
        return error_page(413, "That request was too large.")

    @app.errorhandler(500)
    def server_error(e):
        db.session.rollback()
        return error_page(500, "Something went wrong on our side. Please try again.")

    with app.app_context():
        db.create_all()

    return app


@login_manager.user_loader
def load_user(user_id):
    """The session holds 'id:session_token'. If the token no longer matches (the user logged
    out or changed password), the old cookie stops working."""
    try:
        uid, token = user_id.split(":", 1)
        user = db.session.get(User, int(uid))
    except (ValueError, AttributeError):
        return None
    if user and user.session_token == token and user.is_enabled:
        return user
    return None
