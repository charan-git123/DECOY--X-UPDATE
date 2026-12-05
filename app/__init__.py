import secrets
import threading
import time

from flask import Flask, jsonify, request

from .config import Config, weak_secret

CSP = ("default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
       "connect-src 'self'; font-src 'self'; object-src 'none'; base-uri 'none'; "
       "form-action 'self'; frame-ancestors 'none'")


def _check_secrets(app):
    if app.testing:
        if not app.config.get("SECRET_KEY"):
            app.config["SECRET_KEY"] = secrets.token_hex(32)
        return
    if not app.config.get("SECRET_KEY") and not app.config.get("INGEST_KEY"):
        app.config["SECRET_KEY"] = secrets.token_hex(32)
        app.config["INGEST_KEY"] = secrets.token_hex(32)
        app.logger.warning("SECRET_KEY and INGEST_KEY not set: using random values for this run. "
                           "Sessions reset on restart and decoys cannot report until INGEST_KEY is set.")
        return
    weak = [k for k in ("SECRET_KEY", "INGEST_KEY") if weak_secret(app.config.get(k))]
    if weak:
        raise RuntimeError(f"Refusing to start: {', '.join(weak)} missing, shorter than 16 characters "
                           "or still the .env.example placeholder.")


def _start_sweeper(app):
    from . import lifecycle

    def sweep():
        while True:
            time.sleep(30)
            with app.app_context():
                try:
                    lifecycle.idle_sweep(app.config)
                except Exception:
                    app.logger.exception("idle sweep failed")

    threading.Thread(target=sweep, name="decoyx-idle-sweep", daemon=True).start()


def create_app(test_config=None):
    app = Flask(__name__)
    app.config.from_object(Config)
    if test_config:
        app.config.update(test_config)
    _check_secrets(app)

    from . import auth, db, lifecycle
    from .admin import bp as admin_bp
    from .routes import bp

    with app.app_context():
        db.init_db()
        auth.bootstrap_admin(app.config)
        lifecycle.ensure_initial(app.config)

    app.register_blueprint(bp)
    app.register_blueprint(auth.bp)
    app.register_blueprint(admin_bp)

    @app.after_request
    def security_headers(r):
        h = r.headers
        h.setdefault("Content-Security-Policy", CSP)
        h.setdefault("X-Content-Type-Options", "nosniff")
        h.setdefault("X-Frame-Options", "DENY")
        h.setdefault("Referrer-Policy", "no-referrer")
        h.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        h.setdefault("Cross-Origin-Opener-Policy", "same-origin")
        if app.config.get("SESSION_COOKIE_SECURE"):
            h.setdefault("Strict-Transport-Security", "max-age=31536000")
        if request.path.startswith("/api/"):
            h.setdefault("Cache-Control", "no-store")
        return r

    @app.errorhandler(404)
    def not_found(_):
        return jsonify(error="not found"), 404

    @app.errorhandler(405)
    def not_allowed(_):
        return jsonify(error="method not allowed"), 405

    @app.errorhandler(413)
    def too_large(_):
        return jsonify(error="request body too large"), 413

    @app.errorhandler(500)
    def server_error(_):
        return jsonify(error="internal error"), 500

    if not app.testing and app.config["IDLE_BURN_MIN"] > 0:
        _start_sweeper(app)
    return app
