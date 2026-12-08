# Attacker / defender workstation: a real shell in the browser with real tools.
# Built on the backend image (python3 + nmap already present); adds common
# pentest/admin utilities. Runs on the isolated lab network with NO internet.
FROM cyberlabx-backend:latest
USER root

# Real utilities the player uses from the terminal. (Build needs internet ONCE,
# on the machine that builds the image; the running container has no egress.)
RUN apt-get update && apt-get install -y --no-install-recommends \
      curl wget netcat-openbsd iputils-ping dnsutils less vim-tiny nano jq openssl openssh-client \
      iproute2 tcpdump file binutils procps tree zip unzip xxd net-tools \
 && rm -rf /var/lib/apt/lists/*

COPY . /app/terminal

# Unprivileged player account with a writable home for scripts/exploits.
RUN useradd --create-home --uid 10002 --shell /bin/bash player
ENV TERM_WORKDIR=/home/player PORT=8090
USER 10002
WORKDIR /home/player
EXPOSE 8090
CMD ["python", "-m", "uvicorn", "terminal.ptyserver:app", "--host", "0.0.0.0", "--port", "8090", \
     "--app-dir", "/app", "--log-level", "warning"]
