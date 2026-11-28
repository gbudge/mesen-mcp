FROM python:3.13-slim

# MesenCE's headless testRunner still links against X11/SDL and needs Xvfb on
# Debian/Ubuntu. Keep the emulator binary outside the image; it is mounted
# read-only at runtime so no game content or firmware is distributed.
RUN apt-get update \
    && apt-get install --no-install-recommends -y \
        libgcc-s1 libx11-6 libsdl2-2.0-0 xvfb xauth ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY pyproject.toml uv.lock README.md ./
COPY scripts ./scripts
COPY src ./src
COPY tests ./tests

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    MESEN_STATE_DIR=/state \
    MESEN_ROM_ROOTS=/roms \
    MESEN_BIN=/opt/mesen/Mesen

RUN mkdir -p /state /roms /opt/mesen

# No mandatory runtime dependencies beyond the standard library. Developer
# tooling is supplied by the host's locked uv environment for tests.
CMD ["python3", "-B", "src/server.py"]
