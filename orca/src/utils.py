import os
import json
import sys
import urllib
import uuid
import base64
import hashlib
import cryptography.hazmat.primitives as crypto_primitives
import cryptography.hazmat.primitives.serialization
import cryptography.hazmat.primitives.hmac
import cryptography.hazmat.primitives.hashes
from cryptography.exceptions import InvalidSignature

def get_config():
    global orca_config
    if not "orca_config" in globals():
        with open("/opt/orca/.live-config.json", "r") as fp:
            orca_config = json.loads(fp.read())
    return orca_config

def get_url_expanded(input_url):
    return input_url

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

def try_login(username, password, otp_code = None):
    user_object = lookup_username_object(username)
    password_match = False
    otp_pass = True

    if not user_object is None:
        print("User exists, trying password!")
        if "password" in user_object:
            derived_key = hashlib.pbkdf2_hmac("sha512", password.encode("utf-8"), bytes.fromhex(user_object["salt"]), user_object["pbkdf_iters"])
            if derived_key == bytes.fromhex(user_object["password"]):
                password_match = True
    else:
        print("No user called \"" + username + "\"")

    sys.stdout.flush()

    return (password_match, otp_pass, user_object)

def get_keys():
    cert_types = ["jwt_signing_keys"]
    all_keys = {}

    for cert_type in cert_types:
        all_keys[cert_type] = []
        for cert_def in get_config()[cert_type]:
            cert_parsed = {
                    "private": crypto_primitives.serialization.load_pem_private_key(cert_def["private"].encode("utf-8"), None),
                    "public": crypto_primitives.serialization.load_pem_public_key(cert_def["public"].encode("utf-8"), None),
                    "valid_from": cert_def["valid_from"],
                    "key_id": cert_def["key_id"],
                    "in_use": cert_def["in_use"],
                }

            all_keys[cert_type].append(cert_parsed)

    return all_keys

def dict_to_state(input_dict):
    encryption_key = base64.urlsafe_b64decode(get_config()["state_encryption_key"].encode("utf-8"))
    encryption_iv = os.urandom(16)
    cipher = crypto_primitives.ciphers.Cipher(crypto_primitives.ciphers.algorithms.AES256(encryption_key), crypto_primitives.ciphers.modes.CBC(encryption_iv))
    encryptor = cipher.encryptor()
    json_bytes = json.dumps(input_dict).encode("utf-8")
    padded_json = json_bytes + (b" " * (16 - (len(json_bytes) % 16))) # Pad with spaces
    ciphertext = encryptor.update(padded_json) + encryptor.finalize()

    hmac_key = base64.urlsafe_b64decode(get_config()["state_hmac_key"].encode("utf-8"))
    h = crypto_primitives.hmac.HMAC(hmac_key, crypto_primitives.hashes.SHA512())
    h.update(ciphertext)
    signature = h.finalize()

    return base64.urlsafe_b64encode(encryption_iv + ciphertext).decode("utf-8").replace("=", "") + "." + base64.urlsafe_b64encode(signature).decode("utf-8").replace("=", "")

def state_to_dict(input_state):
    pts = input_state.split(".")
    if len(pts) < 2:
        return None # Invalid format
    aes_blob = base64.urlsafe_b64decode((pts[0] + "===").encode("utf-8"))
    if len(aes_blob) < 32:
        return None # Less than 1 AES block, no data
    encryption_iv = aes_blob[0:16]
    ciphertext = aes_blob[16:]
    signature = base64.urlsafe_b64decode((pts[1] + "===").encode("utf-8"))

    hmac_key = base64.urlsafe_b64decode(get_config()["state_hmac_key"].encode("utf-8"))
    h = crypto_primitives.hmac.HMAC(hmac_key, crypto_primitives.hashes.SHA512())
    h.update(ciphertext)

    try:
        h.verify(signature)
    except InvalidSignature:
        print("INVALID SIGNATURE ON HMAC, PROBABLE CREDENTIAL RE-USE")
        sys.stdout.flush()
        return None

    encryption_key = base64.urlsafe_b64decode(get_config()["state_encryption_key"].encode("utf-8"))
    cipher = crypto_primitives.ciphers.Cipher(crypto_primitives.ciphers.algorithms.AES256(encryption_key), crypto_primitives.ciphers.modes.CBC(encryption_iv))
    decryptor = cipher.decryptor()
    cleartext = decryptor.update(ciphertext) + decryptor.finalize()

    return json.loads(cleartext.decode("utf-8"))






