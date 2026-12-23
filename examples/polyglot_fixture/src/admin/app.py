import requests
from flask import Flask, abort, jsonify, request

from shared.utils.auth import require_admin
from shared.utils.preview import render_preview

app = Flask(__name__)


@app.route("/admin/link-check", methods=["POST"])
@require_admin
def link_check():
    url = request.json.get("url", "")
    response = requests.get(url, timeout=5)
    return jsonify({"status": response.status_code, "length": len(response.content)})


@app.route("/admin/preview", methods=["POST"])
@require_admin
def preview():
    body = request.json.get("template", "")
    return render_preview(body, {"user": request.headers.get("X-User", "")})


@app.route("/healthz")
def healthz():
    return "ok"


@app.errorhandler(404)
def not_found(_):
    abort(404)
