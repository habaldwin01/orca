import os
import json
import requests
import urllib
import uuid
import time
from datetime import datetime
from flask import Blueprint, request, render_template, Response, make_response, redirect
from utils import lookup_username_object, try_login, get_config, get_keys, dict_to_state, state_to_dict, get_url_expanded
import base64

basic_api = Blueprint("basic_api", __name__)

@basic_api.route("/status")
def account_screen():
    return({"status": "ok"})

@basic_api.route("/api/v1/supply-credentials", methods=["POST"])
def credentials_post():
    username = request.form.get("username", None)
    password = request.form.get("password", None)
    otp_code = request.form.get("otp", None)
    state_token = request.form.get("state_token", None)
    state_dict = state_to_dict(str(state_token))
    ctime = time.time()
    if state_dict is not None:
        if "t" not in state_dict.keys() or "i" not in state_dict.keys():
            state_dict = None
    if state_dict is None:
        return Response(json.dumps({
            "error": "invalidState",
            "msg": "An invalid state token was provided"
            }), status=400, mimetype='application/json')
    if (state_dict["ct"] + 60) < ctime:
        return Response(json.dumps({
            "error": "expiredState",
            "msg": "An expired state token was provided",
            "state_time": state_dict["ct"],
            "current_time": ctime
            }), status=400, mimetype='application/json')
    response = {
            "status": "ok"
        }
    password_pass, totp_pass, user_object = try_login(username,password)
    response["user_object"] = user_object
    response["password_ok"] = password_pass
    response["totp_challenge"] = not totp_pass

    return Response(json.dumps(response, indent=4), status=200, mimetype='application/json')

@basic_api.route("/api/v1/supply-credentials", methods=["GET"])
def credentials_get():
    return Response(json.dumps({
            "error": "methodNotAllowed",
            "msg": "This endpoint only supports POST requests"
            }), status=405, mimetype='application/json')

@basic_api.route("/api/v1/userinfo", methods=["GET"])
def userinfo_get():
    return Response(json.dumps({
            "error": "unimplemented",
            "msg": "This endpoint is not yet implemented"
            }), status=500, mimetype='application/json')

@basic_api.route("/api/v1/token", methods=["GET"])
def token_get():
    return Response(json.dumps({
            "error": "unimplemented",
            "msg": "This endpoint is not yet implemented"
            }), status=500, mimetype='application/json')

@basic_api.route("/api/v1/authorize", methods=["GET"])
def authorize_get():
    response_type = request.args.get("response_type", None)
    response_mode = request.args.get("response_mode", None)
    app_state = request.args.get("state", None)
    app_nonce = request.args.get("nonce", None)
    scope = request.args.get("scope", None)
    redirect_uri = request.args.get("redirect_uri", None)
    client_id = request.args.get("client_id", None)




@basic_api.route("/api/v1/logout", methods=["GET"])
def logout_get():
    return Response(json.dumps({
            "error": "unimplemented",
            "msg": "This endpoint is not yet implemented"
            }), status=500, mimetype='application/json')


#@basic_api.route("/api/v1/states/<state_str>", methods=["GET"])
#def parse_state_get(state_str):
#    return Response(json.dumps({
#            "status": "ok",
#            "value": state_to_dict(state_str)
#            }), status=200, mimetype='application/json')

@basic_api.route("/api/v1/jwks.json", methods=["GET"])
def jwk_keys_get():
    jwk_object = {"keys": []}
    all_keys = get_keys()

    for key_obj in all_keys["jwt_signing_keys"]:
        key_dict = {
                "kid": key_obj["key_id"],
                "kty": "OKP",
                "use": "sig",
                "alg": "EdDSA",
                "crv": "Ed25519",
                "x": base64.urlsafe_b64encode(key_obj["public"].public_bytes_raw()).decode("utf-8")
            }
        jwk_object["keys"].append(key_dict)
    return Response(json.dumps(jwk_object, indent=4), status=200, mimetype='application/json')


@basic_api.route("/.well-known/openid-configuration", methods=["GET"])
def openid_config_get():

    skeleton = {
        "token_endpoint": get_config()["ext_url_prefix"] + get_config()["path_prefix"] + "api/v1/token",
        "token_endpoint_auth_methods_supported": [
            "client_secret_post",
            "private_key_jwt",
            "client_secret_basic"
        ],
        "jwks_uri": get_config()["ext_url_prefix"] + get_config()["path_prefix"] + "api/v1/jwks.json",
        "response_modes_supported": [
            "query",
            "fragment",
            "form_post"
        ],
        "subject_types_supported": [
            "pairwise"
        ],
        "id_token_signing_alg_values_supported": [
            "EdDSA"
        ],
        "response_types_supported": [
            "code",
            "id_token",
            "code id_token",
            "id_token token"
        ],
        "scopes_supported": [
            "openid",
            "profile",
            "offline_access"
        ],
        "issuer": get_config()["ext_url_prefix"] + get_config()["path_prefix"],
        "request_uri_parameter_supported": False,
        "userinfo_endpoint": get_config()["ext_url_prefix"] + get_config()["path_prefix"] + "api/v1/userinfo",
        "authorization_endpoint": get_config()["ext_url_prefix"] + get_config()["path_prefix"] + "api/v1/authorize",
        "http_logout_supported": False,
        "frontchannel_logout_supported": False,
        "end_session_endpoint": get_config()["ext_url_prefix"] + get_config()["path_prefix"] + "api/v1/logout",
        "claims_supported": [
            "sub",
            "iss",
            "aud",
            "exp",
            "iat",
            "username",
            "name",
            "tid"
        ]
    }

    return Response(json.dumps(skeleton, indent=4), status=200, mimetype='application/json')

