import os
import json
import sys
import urllib
import uuid
import base64
import hashlib
import subprocess

with open(os.environ.get("ORCA_CONFIG", "/opt/orca/config.json"), "r") as fp:
    orca_config = json.load(fp)
    if not "url_prefix" in orca_config:
        orca_config["url_prefix"] = "/"
    if not "user_db_dir" in orca_config:
        orca_config["user_db_dir"] = "/opt/orca/users"
    if not "ref_db_dir" in orca_config:
        orca_config["ref_db_dir"] = "/opt/orca/refs"
    if not "pbkdf_iters" in orca_config:
        orca_config["pbkdf_iters"] = 1024 * 1024

    if "static_users" in orca_config:
        prefix = "orca_local"
        for user_object in orca_config["static_users"]:
            b32_user = base64.b32encode(user_object["username"].encode("utf-8")).decode("utf-8").replace("=", "")
            b32_user_file = os.path.join(orca_config["user_db_dir"], b32_user + ".json")
            b32_uid = base64.b32encode((prefix + ";" + user_object["username"]).encode("utf-8")).decode("utf-8").replace("=", "")
            b32_uid_lookup = os.path.join(orca_config["ref_db_dir"], b32_uid)

            with open(b32_user_file, "w") as fp:
                salt = os.urandom(64)
                derived_key = hashlib.pbkdf2_hmac("sha512", user_object["password"].encode("utf-8"), salt, orca_config["pbkdf_iters"])
                disk_user_object = {
                        "username": user_object["username"],
                        "password": derived_key.hex(),
                        "salt": salt.hex()
                    }
                fp.write(json.dumps(disk_user_object,indent=4))
            #os.symlink(b32_uid_lookup, b32_user_file)
            print("Created user \"" + user_object["username"] + "\", saving to " + b32_user_file)
            sys.stdout.flush()
    else:
        print("WARNING: No static users")
        sys.stdout.flush()

with open("/opt/orca/.live-config.json", "w") as fp:
    fp.write(json.dumps(orca_config))

subprocess.call(["gunicorn", "-w", "3", "-b", "0.0.0.0:8080", "main:app"])
