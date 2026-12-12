# An X server that accepts any TCP client (Xvfb -listen tcp -ac: x11-open) and a VNC server on it with no password
# (x11vnc -nopw: vnc-no-auth). A virtual framebuffer: no real display, nothing to capture.
FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends xvfb x11vnc && rm -rf /var/lib/apt/lists/*
CMD ["sh", "-c", "Xvfb :0 -listen tcp -ac -screen 0 640x480x16 & sleep 2; exec x11vnc -display :0 -nopw -forever -shared -rfbport 5900"]
