import os
import json
import requests
import urllib
import uuid
from datetime import datetime
import time
from flask import Blueprint, request, render_template, Response, make_response, redirect
from utils import lookup_username_object, try_login, get_config, get_keys, dict_to_state, state_to_dict, get_url_expanded

basic_pages = Blueprint("basic_pages", __name__)

@basic_pages.route("/sso", methods=["GET", "POST"])
def login_page():

    service_name = "UNKNOWN SERVICE"
    return_link = "/"

    username = request.form.get("username", None)
    password = request.form.get("password", None)
    pre_filled_username = None
    pre_filled_password = None
    otp_code = request.form.get("otp", None)
    state_token = request.form.get("state_token", None)
    login_attempt = False
    password_pass = False
    user_object = None
    totp_pass = False
    invalid_token = True

    state_dict = state_to_dict(str(state_token))
    ctime = time.time()
    if state_dict is not None:
        if "t" not in state_dict.keys() or "i" not in state_dict.keys() or "r" not in state_dict.keys():
            state_dict = None
    if state_dict is not None:
        if (state_dict["ct"] + 3600) > ctime: # tokens last for 3600 seconds or 1 hour
            invalid_token = False


    if (not invalid_token) and (username is not None) and (password is not None):
        password_pass, totp_pass, user_object = try_login(username,password,otp_code)
        login_attempt = True
        if password_pass:
            pre_filled_username = username
            pre_filled_password = password

    if (state_dict is None) or invalid_token:
        state_dict = {"t": 1, "i": True, "r": get_url_expanded("/")}
    state_dict["ct"] = time.time()
    state_token = dict_to_state(state_dict)

    if "sn" in state_dict.keys():
        service_name = state_dict["sn"]
    if "cr" in state_dict.keys():
        return_link = state_dict["cr"]

    if password_pass and totp_pass and (user_object is not None):
        return redirect(state_dict["r"])
    else:
        return render_template("login.html", service_name=service_name, return_link=return_link, state_token=state_token, pre_filled_username=pre_filled_username, pre_filled_password=pre_filled_password, password_fail=(not password_pass) and login_attempt, totp_fail=password_pass and (not totp_pass) and login_attempt, invalid_token=invalid_token and login_attempt)

