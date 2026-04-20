import os
import json
import requests
import urllib
import uuid
from datetime import datetime
from flask import Blueprint, request, render_template, Response, make_response, redirect

basic_pages = Blueprint("basic_pages", __name__)

with open(os.environ.get("ORCA_CONFIG", "/opt/orca/config.json"), "r") as fp:
    orca_config = json.load(fp)

@basic_pages.route("/login", methods=['GET'])
def login_page():
    service_name = "UNKNOWN SERVICE"
    return_link = "/"
    return render_template("login.html", service_name=service_name, return_link=return_link)
