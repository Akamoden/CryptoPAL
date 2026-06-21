"""CryptoPAL Streamlit workbench."""

from __future__ import annotations

import streamlit as st

import cryptopal
from cryptopal import (
    analyze,
    asymmetric,
    classic,
    encoding,
    grep,
    hash as chash,
    kdf,
    mac,
    oracle,
    padding,
    pipeline,
    sign,
    symmetric,
)

st.set_page_config(
    page_title="CryptoPAL",
    page_icon="🔐",
    layout="wide",
    initial_sidebar_state="expanded",
)

PAGES = [
    "Analyze",
    "Pipeline",
    "Hash & MAC",
    "KDF",
    "Symmetric",
    "Asymmetric",
    "Signatures",
    "Classical",
    "Oracle Labs",
]


def init_state() -> None:
    if "scratch" not in st.session_state:
        st.session_state.scratch = b""
    if "scratch_name" not in st.session_state:
        st.session_state.scratch_name = "empty"


def set_scratch(data: bytes, name: str = "buffer") -> None:
    st.session_state.scratch = data
    st.session_state.scratch_name = name


def working_bytes(upload: bytes | None, use_scratch: bool) -> bytes:
    if use_scratch and st.session_state.scratch:
        return st.session_state.scratch
    if upload is not None:
        return upload
    return b""


def sidebar() -> str:
    st.sidebar.title("CryptoPAL")
    st.sidebar.caption(f"v{cryptopal.__version__} · Rust engine + Streamlit")
    page = st.sidebar.radio("Section", PAGES, label_visibility="collapsed")
    st.sidebar.divider()
    st.sidebar.subheader("Scratch buffer")
    st.sidebar.write(f"**{st.session_state.scratch_name}** — {len(st.session_state.scratch)} bytes")
    if st.session_state.scratch and st.sidebar.button("Clear scratch"):
        set_scratch(b"", "empty")
        st.rerun()
    return page


def data_input(key: str, label: str = "Input") -> tuple[bytes | None, bool]:
    col1, col2 = st.columns(2)
    with col1:
        uploaded = st.file_uploader(f"{label} (file)", key=f"{key}_file")
        upload_bytes = uploaded.read() if uploaded else None
    with col2:
        text = st.text_area(f"{label} (text / hex)", key=f"{key}_text", height=120)
        use_scratch = st.checkbox("Use scratch buffer", key=f"{key}_scratch")
    raw = upload_bytes
    if text.strip():
        t = text.strip()
        if t.startswith("0x"):
            t = t[2:]
        try:
            if all(c in "0123456789abcdefABCDEF \n\r\t" for c in t.replace(" ", "")):
                raw = encoding.hex_decode(t.replace(" ", ""))
            else:
                raw = t.encode("utf-8")
        except cryptopal.CryptopalError as exc:
            st.error(str(exc))
    return raw, use_scratch


def page_analyze() -> None:
    st.header("Analyze & forensics")
    raw, use_scratch = data_input("analyze")
    data = working_bytes(raw, use_scratch)
    if not data:
        st.info("Upload a file, paste hex/text, or load the scratch buffer.")
        return

    report = analyze.analyze_bytes(data)
    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Size", f"{report['size']} B")
    c2.metric("Entropy", f"{report['entropy']:.2f}")
    c3.metric("Type", report["file_type"])
    c4.metric("Label", report["entropy_label"])

    st.subheader("Hex preview")
    st.code(analyze.hex_preview(data, 32), language="text")

    st.subheader("Pattern detection")
    patterns = grep.detect_patterns(data)
    if patterns:
        for line in patterns:
            st.write(f"• {line}")
    else:
        st.write("No embedded patterns detected.")

    st.subheader("Strings (min length 4)")
    strings = analyze.strings(data, 4)
    st.text("\n".join(strings[:200]) or "(none)")

    freq = analyze.byte_frequency(data)[:16]
    if freq:
        st.subheader("Top byte frequencies")
        st.table([{"byte": f"0x{b:02x}", "count": c} for b, c in freq])

    regex = st.text_input("Regex search", placeholder=r"password|secret|key")
    if regex:
        try:
            hits = grep.search(data, regex)
            st.write(f"{len(hits)} matches")
            st.text("\n".join(hits[:100]))
        except cryptopal.CryptopalError as exc:
            st.error(str(exc))

    if st.button("Save to scratch"):
        set_scratch(data, "analyze input")


def page_pipeline() -> None:
    st.header("Transform pipeline")
    st.caption("Comma-separated steps: `hex`, `b64`, `xor:2f`, `xors:ICE`, `>hex`, `>b64`, `>ascii`")
    raw, use_scratch = data_input("pipe")
    data = working_bytes(raw, use_scratch)
    steps = st.text_input("Pipeline", value=">hex", placeholder="xor:41,>b64")
    if not data:
        st.info("Provide input data first.")
        return
    if st.button("Run pipeline"):
        try:
            result = pipeline.convert(data, steps)
            for line in result["previews"]:
                st.text(line)
            for line in result["prints"]:
                st.success(line)
            out = result["output"]
            st.subheader("Output")
            st.code(encoding.hex_encode(out), language="text")
            set_scratch(out, "pipeline output")
        except cryptopal.CryptopalError as exc:
            st.error(str(exc))


def page_hash_mac() -> None:
    st.header("Hash & MAC")
    raw, use_scratch = data_input("hash")
    data = working_bytes(raw, use_scratch)
    if not data:
        st.info("Provide input data.")
        return
    alg = st.selectbox("Algorithm", ["md5", "sha1", "sha256", "hmac-md5", "hmac-sha1", "hmac-sha256"])
    if alg.startswith("hmac"):
        key = st.text_input("HMAC key (hex)", value="00" * 16)
        key_bytes = encoding.hex_decode(key.replace(" ", ""))
        if st.button("Compute"):
            tag = mac.hmac_digest(alg, key_bytes, data)
            st.code(encoding.hex_encode(tag), language="text")
    else:
        if st.button("Compute"):
            st.code(chash.digest_hex(alg, data), language="text")


def page_kdf() -> None:
    st.header("Key derivation")
    password = st.text_input("Password", value="password")
    pw = password.encode("utf-8")
    kind = st.selectbox("KDF", ["PBKDF2-SHA256", "HKDF-SHA256", "scrypt", "Argon2id"])
    length = st.number_input("Output length (bytes)", min_value=1, max_value=128, value=32)
    if kind == "PBKDF2-SHA256":
        salt = encoding.hex_decode(st.text_input("Salt (hex)", "73616c74"))
        iters = int(st.number_input("Iterations", value=100_000))
        if st.button("Derive"):
            dk = kdf.pbkdf2_sha256(pw, salt, iters, int(length))
            st.code(encoding.hex_encode(dk), language="text")
    elif kind == "HKDF-SHA256":
        ikm = pw
        salt_hex = st.text_input("Salt (hex, optional)")
        info = st.text_input("Info", value="").encode("utf-8")
        salt = encoding.hex_decode(salt_hex) if salt_hex.strip() else None
        if st.button("Derive"):
            dk = kdf.hkdf(ikm, salt, info, int(length))
            st.code(encoding.hex_encode(dk), language="text")
    elif kind == "scrypt":
        salt = encoding.hex_decode(st.text_input("Salt (hex)", "00" * 8))
        log_n = int(st.number_input("log_n", value=15))
        if st.button("Derive"):
            dk = kdf.scrypt(pw, salt, log_n, 8, 1, int(length))
            st.code(encoding.hex_encode(dk), language="text")
    else:
        salt = st.text_input("Salt (text)", "saltbytes!").encode("utf-8")
        mem = int(st.number_input("Memory (KiB)", value=65536))
        if st.button("Derive"):
            dk = kdf.argon2id(pw, salt, mem, 3, 4, int(length))
            st.code(encoding.hex_encode(dk), language="text")


def page_symmetric() -> None:
    st.header("Symmetric crypto")
    tab1, tab2, tab3 = st.tabs(["AES block", "AES-GCM", "ChaCha20-Poly1305"])
    with tab1:
        raw, use_scratch = data_input("aes")
        data = working_bytes(raw, use_scratch)
        key_hex = st.text_input("Key (hex, 16 or 32 bytes)", "00" * 16)
        mode = st.selectbox("Mode", ["ecb", "cbc", "ctr"])
        direction = st.selectbox("Direction", ["enc", "dec"])
        pad = st.selectbox("Padding", ["none", "pkcs7"])
        iv_hex = st.text_input("IV (hex, 16 bytes, CBC/CTR)", "00" * 16)
        if st.button("AES block op") and data:
            try:
                key = encoding.hex_decode(key_hex.replace(" ", ""))
                iv = encoding.hex_decode(iv_hex.replace(" ", "")) if mode != "ecb" else None
                out = symmetric.aes_block(key, mode, direction, data, iv, pad)
                st.code(encoding.hex_encode(out), language="text")
                set_scratch(out, "aes output")
            except cryptopal.CryptopalError as exc:
                st.error(str(exc))
    with tab2:
        data = st.text_area("Plaintext / payload (hex)").replace(" ", "")
        key_hex = st.text_input("GCM key (hex)", "00" * 16, key="gcm_key")
        nonce_hex = st.text_input("Nonce (hex, 12 bytes)", "00" * 12, key="gcm_nonce")
        aad_hex = st.text_input("AAD (hex, optional)", "", key="gcm_aad")
        track = st.checkbox("Track nonces (session)", key="gcm_track")
        if "gcm_tracker" not in st.session_state:
            st.session_state.gcm_tracker = symmetric.GcmNonceTracker()
        col1, col2 = st.columns(2)
        with col1:
            if st.button("GCM encrypt"):
                try:
                    pt = encoding.hex_decode(data) if data else b"hello"
                    key = encoding.hex_decode(key_hex.replace(" ", ""))
                    nonce = encoding.hex_decode(nonce_hex.replace(" ", ""))
                    aad = encoding.hex_decode(aad_hex.replace(" ", "")) if aad_hex.strip() else None
                    tracker = st.session_state.gcm_tracker if track else None
                    ct = symmetric.aes_gcm_encrypt(key, pt, nonce, aad, tracker)
                    st.code(encoding.hex_encode(ct), language="text")
                except cryptopal.CryptopalError as exc:
                    st.error(str(exc))
        with col2:
            if st.button("Reset GCM tracker"):
                st.session_state.gcm_tracker = symmetric.GcmNonceTracker()
    with tab3:
        st.caption("32-byte key, 12-byte nonce")
        if st.button("ChaCha20-Poly1305 encrypt (demo)"):
            key = bytes(32)
            nonce = bytes(12)
            ct = symmetric.chacha20_poly1305_encrypt(key, b"demo", nonce, None)
            st.code(encoding.hex_encode(ct), language="text")


def page_asymmetric() -> None:
    st.header("Asymmetric crypto")
    tab1, tab2, tab3, tab4 = st.tabs(["RSA", "X25519", "ECDH P-256", "DH"])
    with tab1:
        if st.button("Generate RSA-2048"):
            kp = asymmetric.rsa_gen(2048, 65537)
            st.json(kp)
        st.caption("RSA-OAEP encrypt/decrypt uses hex n, e, d from generated key.")
    with tab2:
        if st.button("Generate X25519 pair"):
            kp = asymmetric.x25519_gen()
            st.write("Private:", encoding.hex_encode(kp["private"]))
            st.write("Public:", encoding.hex_encode(kp["public"]))
        c1, c2 = st.columns(2)
        with c1:
            priv = st.text_input("Your private (hex)")
        with c2:
            peer = st.text_input("Peer public (hex)")
        if st.button("X25519 shared secret") and priv and peer:
            shared = asymmetric.x25519_shared_secret(
                encoding.hex_decode(priv.replace(" ", "")),
                encoding.hex_decode(peer.replace(" ", "")),
            )
            st.code(encoding.hex_encode(shared), language="text")
    with tab3:
        if st.button("Generate ECDH P-256 pair"):
            kp = asymmetric.ecdh_p256_gen()
            st.write("Private:", encoding.hex_encode(kp["private"]))
            st.write("Public:", encoding.hex_encode(kp["public"]))
    with tab4:
        st.caption("Classic modular DH — p, g, private, peer public as hex.")


def page_signatures() -> None:
    st.header("Digital signatures")
    tab1, tab2 = st.tabs(["Ed25519", "ECDSA P-256"])
    with tab1:
        if st.button("Generate Ed25519"):
            kp = sign.ed25519_gen()
            st.write("Seed:", encoding.hex_encode(kp["seed"]))
            st.write("Public:", encoding.hex_encode(kp["public"]))
            pkcs8 = encoding.ed25519_pkcs8_wrap(kp["seed"])
            spki = encoding.ed25519_spki_wrap(kp["public"])
            st.caption("PKCS#8 / SPKI DER available via encoding module")
            st.text(f"PKCS#8 len={len(pkcs8)}  SPKI len={len(spki)}")
        msg = st.text_input("Message", "CryptoPAL")
        seed_hex = st.text_input("Seed (hex)")
        if st.button("Sign") and seed_hex:
            sig = sign.ed25519_sign_msg(encoding.hex_decode(seed_hex.replace(" ", "")), msg.encode())
            st.code(encoding.hex_encode(sig), language="text")
    with tab2:
        if st.button("Generate ECDSA P-256"):
            kp = sign.ecdsa_p256_gen()
            st.write("Private:", encoding.hex_encode(kp["private"]))
            st.write("Public:", encoding.hex_encode(kp["public"]))


def page_classical() -> None:
    st.header("Classical cryptanalysis")
    raw, use_scratch = data_input("classical")
    data = working_bytes(raw, use_scratch)
    if not data:
        st.info("Provide ciphertext bytes.")
        return
    if st.button("Single-byte XOR brute (top 5)"):
        hits = classic.xor_bruteforce(data, 5)
        for hit in hits:
            st.write(f"key=0x{hit['key']:02x} score={hit['score']:.2f}")
            st.text(hit["plaintext"][:200].decode("utf-8", errors="replace"))
    if st.button("Repeating-key XOR crack"):
        try:
            result = classic.repeating_key_xor(data)
            st.write("Key:", encoding.hex_encode(result["key"]))
            st.text(result["plaintext"][:500].decode("utf-8", errors="replace"))
        except cryptopal.CryptopalError as exc:
            st.error(str(exc))
    if st.button("ECB duplicate-block detect"):
        st.write("Likely ECB:", classic.ecb_detect(data, 16))


def page_oracle() -> None:
    st.header("Oracle labs")
    st.caption("Built-in vulnerable oracles for learning — byte-at-a-time ECB and CBC padding oracle.")
    secret = st.text_input("Hidden secret", value="YELLOW SUBMARINE").encode("utf-8")
    tab1, tab2 = st.tabs(["ECB byte-at-a-time", "CBC padding oracle"])
    with tab1:
        if st.button("Run ECB lab attack"):
            with st.spinner("Attacking oracle…"):
                result = oracle.ecb_lab_attack(secret)
            st.write("Success:", result["success"])
            st.text_area(
                "Recovered",
                result["recovered"].decode("utf-8", errors="replace"),
                height=80,
            )
    with tab2:
        prefix = st.text_input("User prefix", "user_input=").encode("utf-8")
        if st.button("Run CBC padding oracle attack"):
            with st.spinner("Attacking oracle…"):
                result = oracle.cbc_padding_lab_attack(secret, prefix)
            st.write("Success:", result["success"])
            st.text_area(
                "Recovered",
                result["recovered"].decode("utf-8", errors="replace"),
                height=80,
            )


def main() -> None:
    init_state()
    page = sidebar()
    handlers = {
        "Analyze": page_analyze,
        "Pipeline": page_pipeline,
        "Hash & MAC": page_hash_mac,
        "KDF": page_kdf,
        "Symmetric": page_symmetric,
        "Asymmetric": page_asymmetric,
        "Signatures": page_signatures,
        "Classical": page_classical,
        "Oracle Labs": page_oracle,
    }
    handlers[page]()


if __name__ == "__main__":
    main()
