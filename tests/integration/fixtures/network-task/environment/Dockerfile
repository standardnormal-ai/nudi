# No tmux in this image: Terminus 2 installs it during setup.
FROM python:3.12-slim
COPY fetches /usr/local/bin/fetches
RUN chmod 755 /usr/local/bin/fetches && mkdir /app
