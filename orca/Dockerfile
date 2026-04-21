FROM python:3.9.20-bookworm
SHELL ["/bin/bash", "-c"]
RUN pip install flask gunicorn requests pillow pyjwt cryptography
COPY src /opt/orca/src
WORKDIR /opt/orca/src
RUN mkdir -p /opt/orca/keys
RUN mkdir -p /opt/orca/refs
RUN mkdir -p /opt/orca/users
RUN echo "{}" > /opt/orca/config.json
ENTRYPOINT ["python3", "setup_script.py"]
STOPSIGNAL SIGQUIT
