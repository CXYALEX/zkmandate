FROM rust:1.78-bookworm

RUN apt-get update && apt-get install -y --no-install-recommends \
    python3 python3-pip python3-venv pkg-config libssl-dev \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /zkmandate

COPY Cargo.toml Cargo.lock* ./
COPY crates/ crates/

RUN cargo build --release

COPY python/ python/
RUN python3 -m venv /opt/venv \
    && /opt/venv/bin/pip install --quiet --upgrade pip \
    && cd python && /opt/venv/bin/pip install --quiet -e '.[dev]' && cd .. \
    && /opt/venv/bin/pip install --quiet pandas matplotlib seaborn

COPY scripts/ scripts/
COPY plots/ plots/
COPY experiments/ experiments/
COPY INSTALL.md REPRODUCE.md ARTIFACT.md README.md ./

ENV PATH="/opt/venv/bin:${PATH}"

RUN chmod +x scripts/*.sh

CMD ["bash", "scripts/run_all_experiments.sh"]
