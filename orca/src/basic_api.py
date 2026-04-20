import os
import json
import requests
import urllib
import uuid
from datetime import datetime
from flask import Blueprint, request, render_template, Response, make_response, redirect
from utils import lookup_username_object, try_login, get_config

basic_api = Blueprint("basic_api", __name__)

@basic_api.route("/status")
def account_screen():
    return({"status": "ok"})

@basic_api.route("/api/v1/credentials", methods=["POST"])
def credentials_post():
    username = request.form.get("username", None)
    password = request.form.get("password", None)
    response = {
            "status": "ok"
        }
    password_pass, totp_pass, user_object = try_login(username,password)
    response["user_object"] = user_object
    response["password_ok"] = password_pass
    response["totp_challenge"] = not totp_pass
    #redirect_url = "/"
    #return redirect(orca_config["url_prefix"] + redirect_url)
    return Response(json.dumps(response), status=200, mimetype='application/json')

@basic_api.route("/api/v1/credentials", methods=["GET"])
def credentials_get():
    return Response(json.dumps({
            "error": "methodNotAllowed",
            "msg": "This endpoint only supports POST requests"
            }), status=405, mimetype='application/json')

@basic_api.route("/api/v1/whoami", methods=["GET"])
def whoami_get():
    return Response(json.dumps({
            "error": "unimplemented",
            "msg": "This endpoint is not yet implemented"
            }), status=500, mimetype='application/json')
