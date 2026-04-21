import os
import json
import sys
import urllib
import uuid
import base64
import hashlib
import subprocess
#from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import cryptography.hazmat.primitives as crypto_primitives
import cryptography.hazmat.primitives.serialization
from cryptography.exceptions import InvalidSignature
#from cryptography import x509
from datetime import datetime

current_unix_timestamp = int((datetime.utcnow() - datetime(1970, 1, 1)).total_seconds())

with open(os.environ.get("ORCA_CONFIG", "/opt/orca/config.json"), "r") as fp:
    orca_config = json.load(fp)

if not "path_prefix" in orca_config:
    orca_config["path_prefix"] = "/"
if not orca_config["path_prefix"].startswith("/"):
    raise RuntimeError("ERROR: Config property \"path_prefix\" must start and end with a forward slash")
if not orca_config["path_prefix"].endswith("/"):
    raise RuntimeError("ERROR: Config property \"path_prefix\" must start and end with a forward slash")
if not "ext_url_prefix" in orca_config:
    print("WARNING: External domain not set, using the default value \"http://localhost:8080\"")
    orca_config["ext_url_prefix"] = "http://localhost:8080"
if not "well_known_url_prefix" in orca_config:
    orca_config["well_known_url_prefix"] = orca_config["ext_url_prefix"] + orca_config["path_prefix"]
if not orca_config["well_known_url_prefix"].endswith("/"):
    raise RuntimeError("ERROR: Config property \"well_known_url_prefix\" must end with a forward slash")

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
                    "salt": salt.hex(),
                    "pbkdf_iters": orca_config["pbkdf_iters"]
                }
            fp.write(json.dumps(disk_user_object,indent=4))
        os.symlink(b32_user_file, b32_uid_lookup)
        print("Created user \"" + user_object["username"] + "\", saving to " + b32_user_file)
else:
    print("WARNING: No static users")


#private_key = ec.generate_private_key(ec.SECP256K1())
#public_key = private_key.public_key()

def init_signing_eddsa_keys(sc_type):
    if not sc_type in orca_config:
        orca_config[sc_type] = []

    if len(orca_config[sc_type]) == 0:
        private_key = Ed25519PrivateKey.generate()

        orca_config[sc_type].append({
                "private": private_key.private_bytes(crypto_primitives.serialization.Encoding.PEM, crypto_primitives.serialization.PrivateFormat.PKCS8, crypto_primitives.serialization.NoEncryption()).decode("utf-8")
            })

    for cert_def in orca_config[sc_type]:
        if "key_id" not in cert_def:
            cert_def["key_id"] = str(uuid.uuid4())
        if "valid_from" not in cert_def:
            cert_def["valid_from"] = current_unix_timestamp
        if "in_use" not in cert_def:
            cert_def["in_use"] = True
        if "private" not in cert_def:
            raise RuntimeError("Missing private key on input cert in config file at \"" + sc_type + "\"!")

        #public_cert = x509.load_pem_x509_certificate(cert_def["public"].encode("utf-8"))
        loaded_private_key = crypto_primitives.serialization.load_pem_private_key(cert_def["private"].encode("utf-8"), None)
        public_key = loaded_private_key.public_key()

        if "public" not in cert_def:
            cert_def["public"] = public_key.public_bytes(crypto_primitives.serialization.Encoding.PEM, crypto_primitives.serialization.PublicFormat.SubjectPublicKeyInfo).decode("utf-8")

init_signing_eddsa_keys("jwt_signing_keys")



if not "state_encryption_key" in orca_config:
    orca_config["state_encryption_key"] = base64.urlsafe_b64encode(os.urandom(32)).decode("utf-8")

if not "state_hmac_key" in orca_config:
    orca_config["state_hmac_key"] = base64.urlsafe_b64encode(os.urandom(32)).decode("utf-8")

#try:
#    signature = private_key.sign(b"my authenticated message")
#    public_key.verify(signature, b"my authenticated message")
#    print("ECDSA Keypair generated successfully.")
#except InvalidSignature:
#    print("ECDSA Keypair error.")


print(json.dumps(orca_config, indent=2))

with open("/opt/orca/.live-config.json", "w") as fp:
    fp.write(json.dumps(orca_config, indent=4))

sys.stdout.flush()
subprocess.call(["gunicorn", "-w", "3", "-b", "0.0.0.0:8080", "main:app"])
