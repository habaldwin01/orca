import os
import json
import sys
import urllib
import uuid
import base64
import hashlib

def get_config():
    global orca_config
    if not "orca_config" in globals():
        with open("/opt/orca/.live-config.json", "r") as fp:
            orca_config = json.loads(fp.read())
    return orca_config

def lookup_username_object(username):
    b32_user = base64.b32encode(username.encode("utf-8")).decode("utf-8").replace("=", "")
    b32_user_file = os.path.join(get_config()["user_db_dir"], b32_user + ".json")
    user_object = None
    try_pull_ext = False
    try:
        print("Trying " + b32_user_file)
        with open(b32_user_file, "r") as fp:
            user_object = json.loads(fp.read())
    except Exception:
        try_pull_ext = True

    if try_pull_ext:
        pass

    return user_object

def try_login(username, password):
    user_object = lookup_username_object(username)
    password_match = False
    otp_pass = True

    if not user_object is None:
        print("User exists, trying password!")
        if "password" in user_object:
            derived_key = hashlib.pbkdf2_hmac("sha512", password.encode("utf-8"), bytes.fromhex(user_object["salt"]), orca_config["pbkdf_iters"])
            if derived_key == bytes.fromhex(user_object["password"]):
                password_match = True
    else:
        print("No user called \"" + username + "\"")

    sys.stdout.flush()

    return (password_match, otp_pass, user_object)
