# CryptoPAL

A learning-oriented cryptography and cryptanalysis workbench — Rust engine, CLI REPL, Python bindings, and Streamlit UI.

**Not for production use.** This project exists to explore how crypto primitives work, run classical attacks, and practice forensics-style analysis.

## About this project

CryptoPAL was developed with **AI assistance** (Cursor / Claude). I retain control over architectural decisions, dependency choices, and review of all output. Implementation is a collaboration: the AI drafts and iterates; I steer scope, reject bad approaches, and verify behavior.

I am doing this work while managing **cervical myelopathy**, which affects dexterity and stamina. AI-assisted tooling helps me keep building and learning Rust/crypto at a sustainable pace without sacrificing review quality.

## Features

| Layer | What you get |
|-------|----------------|
| **cryptopal-core** | Hashes, HMAC, KDFs, AES modes, AEAD, RSA/OAEP/PSS, DH, X25519, ECDH P-256, Ed25519, ECDSA, PEM/DER/SPKI/PKCS#8, oracle labs |
| **cryptopal-cli** | Interactive REPL for forensics, classical attacks, and crypto ops |
| **cryptopal-py** | PyO3 bindings mirroring the core prelude |
| **Streamlit UI** | Browser workbench over the Python bindings |

## Requirements

- Rust (stable, 2024 edition)
- Python 3.10+ (for bindings / UI)
- [maturin](https://www.maturin.rs/) (to build the Python extension)

## Build & run (CLI)

```bash
cargo build --release
cargo test --test smoke
cargo clippy -- -D warnings

cargo run --release -p cryptopal-cli -- path/to/file.bin
```

## Python bindings

```bash
cd crates/cryptopal-py
maturin build --release
pip install ../../target/wheels/cryptopal-*.whl
```

```python
import cryptopal
from cryptopal import hash, encoding, symmetric

print(hash.digest_hex("sha256", b"hello"))
```

## Streamlit UI

```bash
cd crates/cryptopal-py
pip install -r requirements-ui.txt
pip install ../../target/wheels/cryptopal-*.whl
streamlit run streamlit_app.py
```

## Workspace layout

```
crates/
  cryptopal-core/   # Rust crypto engine
  cryptopal-cli/    # REPL binary
  cryptopal-py/     # PyO3 + Streamlit app
```

## License

No license file yet — treat as personal learning code unless otherwise noted.
