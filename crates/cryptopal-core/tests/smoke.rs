use cryptopal_core::analyze;
use cryptopal_core::classic::{
    crack_with_key_size, detect_ecb, hamming_distance, xor_apply, xor_brute,
};
use cryptopal_core::encoding::{self, WireFormat};
use cryptopal_core::oracle::{CbcPaddingLabOracle, EcbLabOracle};
use cryptopal_core::padding::{pkcs7_pad, pkcs7_unpad, pkcs7_valid};
use cryptopal_core::symmetric::{aes128_ecb_decrypt, aes128_ecb_encrypt, PaddingMode};
use cryptopal_core::types::{Key, KeyAlgorithm};

#[test]
fn smoke_encoding_roundtrip() {
    let raw = b"CryptoPAL smoke";
    let hex = encoding::encode(raw, WireFormat::Hex);
    let back = encoding::decode(hex.as_bytes(), WireFormat::Hex).unwrap();
    assert_eq!(back.as_bytes(), raw);
}

#[test]
fn smoke_pkcs7_roundtrip() {
    let data = b"YELLOW SUBMARINE";
    let padded = pkcs7_pad(data, 16).unwrap();
    assert!(pkcs7_valid(padded.as_bytes(), 16));
    let plain = pkcs7_unpad(padded.as_bytes(), 16).unwrap();
    assert_eq!(plain.as_bytes(), data);
}

#[test]
fn smoke_single_byte_xor_brute() {
    let plain = b"The message is not long but it is english!";
    let ct = xor_apply(plain, &[0x42]);
    let hit = xor_brute(ct.as_bytes(), 1).into_iter().next().unwrap();
    assert_eq!(hit.key, 0x42);
    assert_eq!(hit.plaintext.as_bytes(), plain);
}

#[test]
fn smoke_hamming_and_repeating_xor() {
    let dist = hamming_distance(b"this is a test", b"wokka wokka!!!").unwrap();
    assert_eq!(dist, 37);

    let ct = xor_apply(
        b"Eat, drink, and be merry, for tomorrow we die!",
        b"key",
    );
    let result = crack_with_key_size(ct.as_bytes(), 3).unwrap();
    assert_eq!(result.key.as_bytes(), b"key");
}

#[test]
fn smoke_ecb_detection() {
    let block = vec![0u8; 16];
    let mut data = block.clone();
    data.extend_from_slice(&block);
    data.extend_from_slice(&[1, 2, 3, 4]);
    let det = detect_ecb(&data, 16);
    assert!(det.likely_ecb);
    assert_eq!(det.duplicate_blocks, 1);
}

#[test]
fn smoke_aes_ecb_roundtrip() {
    let key = Key::new(KeyAlgorithm::Aes128, &[0xAB; 16]).unwrap();
    let pt = b"CryptoPAL AES smoke test!!";
    let ct = aes128_ecb_encrypt(&key, pt, PaddingMode::Pkcs7).unwrap();
    let dec = aes128_ecb_decrypt(&key, ct.as_bytes(), PaddingMode::Pkcs7).unwrap();
    assert_eq!(dec.as_bytes(), pt);
}

#[test]
fn smoke_ecb_lab_oracle() {
    let secret = b"SmokeTestSecret";
    let lab = EcbLabOracle::random(secret).unwrap();
    let recovered = lab.recover_secret().unwrap();
    assert_eq!(recovered.as_bytes(), secret);
}

#[test]
fn smoke_cbc_padding_lab_oracle() {
    let secret = b"PO smoke";
    let lab = CbcPaddingLabOracle::random(secret).unwrap();
    let recovered = lab.recover_secret_with_prefix(b"").unwrap();
    assert_eq!(recovered.as_bytes(), secret);
}

#[test]
fn smoke_analyze_report() {
    let report = analyze::analyze(b"hello world");
    assert_eq!(report.size, 11);
    assert!(report.entropy > 0.0);
}

#[test]
fn smoke_rsa_raw_roundtrip() {
    use cryptopal_core::asymmetric::{parse_hex, rsa_decrypt, rsa_encrypt, rsa_from_primes};

    let p = parse_hex("fb").unwrap(); // 251
    let q = parse_hex("101").unwrap(); // 257
    let pair = rsa_from_primes(&p, &q, 17).unwrap();
    let msg = b"Hi";
    let ct = rsa_encrypt(&pair.public, msg).unwrap();
    let pt = rsa_decrypt(&pair.private, ct.as_bytes()).unwrap();
    assert_eq!(pt.as_bytes(), msg);
}

#[test]
fn smoke_dh_shared_secret() {
    use cryptopal_core::asymmetric::{dh_public, dh_shared, parse_hex, DhParams};

    let params = DhParams {
        p: parse_hex("b").unwrap(),
        g: parse_hex("5").unwrap(),
    };
    let a = parse_hex("6").unwrap();
    let b = parse_hex("7").unwrap();
    let a_pub = dh_public(&params, &a);
    let b_pub = dh_public(&params, &b);
    let s1 = dh_shared(&params, &a, &b_pub);
    let s2 = dh_shared(&params, &b, &a_pub);
    assert_eq!(s1, s2);
}

#[test]
fn smoke_hash_vectors() {
    use cryptopal_core::hash::{hash_hex, HashAlgorithm};

    assert_eq!(
        hash_hex(HashAlgorithm::Md5, b""),
        "d41d8cd98f00b204e9800998ecf8427e"
    );
    assert_eq!(
        hash_hex(HashAlgorithm::Sha1, b""),
        "da39a3ee5e6b4b0d3255bfef95601890afd80709"
    );
    assert_eq!(
        hash_hex(HashAlgorithm::Sha256, b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        hash_hex(HashAlgorithm::Sha256, b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        hash_hex(
            HashAlgorithm::Sha256,
            b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
        ),
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
    );
}

#[test]
fn smoke_hmac_sha256_rfc4231() {
    use cryptopal_core::encoding;
    use cryptopal_core::mac::{hmac, MacAlgorithm};

    let key = vec![0x0bu8; 20];
    let tag = hmac(MacAlgorithm::HmacSha256, &key, b"Hi There");
    assert_eq!(
        encoding::hex_encode(tag.as_bytes()),
        "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
    );
}

#[test]
fn smoke_pbkdf2_sha256() {
    use cryptopal_core::encoding;
    use cryptopal_core::kdf::pbkdf2_hmac_sha256;

    let dk = pbkdf2_hmac_sha256(b"password", b"salt", 1, 32).unwrap();
    assert_eq!(
        encoding::hex_encode(dk.as_bytes()),
        "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"
    );
}

#[test]
fn smoke_pbkdf2_sha1_rfc6070() {
    use cryptopal_core::encoding;
    use cryptopal_core::kdf::pbkdf2_hmac_sha1;

    let dk = pbkdf2_hmac_sha1(b"password", b"salt", 1, 20).unwrap();
    assert_eq!(
        encoding::hex_encode(dk.as_bytes()),
        "0c60c80f961f0e71f3a9b524af6012062fe037a6"
    );
}

#[test]
fn smoke_hmac_hkdf_extract() {
    use cryptopal_core::encoding;
    use cryptopal_core::hash::{hash_hex, HashAlgorithm};
    use cryptopal_core::mac::{hmac, MacAlgorithm};

    let inner = encoding::hex_decode(
        b"36373435323330313e3f3c3d3a3636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636360b0b0b0b0b0b0b0b0b0b0b",
    )
    .unwrap();
    assert_eq!(
        hash_hex(HashAlgorithm::Sha256, &inner),
        "2a8a81ad2295acd402ecff1d4526370f50c1ec42d18da2afea240a88a053414f"
    );

    let salt = encoding::hex_decode(b"000102030405060708090a0b0c").unwrap();
    let ikm = vec![0x0bu8; 11];
    assert_eq!(
        encoding::hex_encode(hmac(MacAlgorithm::HmacSha256, &salt, &ikm).as_bytes()),
        "8265f69d7ff7e5013793015ca0ef920cb1682199c8bc3a00da0cab47b7b00fdf"
    );
}

#[test]
fn smoke_hkdf_sha256() {
    use cryptopal_core::encoding;
    use cryptopal_core::kdf::{hkdf_expand, hkdf_extract};

    let ikm = vec![0x0bu8; 11];
    let salt = encoding::hex_decode(b"000102030405060708090a0b0c").unwrap();
    let info = encoding::hex_decode(b"f0f1f2f3f4f5f6f7f8f9").unwrap();
    let prk = hkdf_extract(Some(&salt), &ikm);
    assert_eq!(
        encoding::hex_encode(prk.as_bytes()),
        "8265f69d7ff7e5013793015ca0ef920cb1682199c8bc3a00da0cab47b7b00fdf"
    );
    let okm = hkdf_expand(prk.as_bytes(), &info, 42).unwrap();
    assert_eq!(
        encoding::hex_encode(okm.as_bytes()),
        "58dce10d5801cdfda831726bfebcb743d14a7ee83aa057a93d59b0a1317ff09d105ccecf535692b14dd5"
    );
}

#[test]
fn smoke_aes_gcm_roundtrip() {
    use cryptopal_core::symmetric::{aes_gcm_decrypt, aes_gcm_encrypt, AesGcmParams};
    use cryptopal_core::types::{Key, KeyAlgorithm};

    let key = Key::new(KeyAlgorithm::Aes128, &[0xAA; 16]).unwrap();
    let params = AesGcmParams {
        key,
        nonce: [0x01; 12],
        aad: b"header".to_vec(),
    };
    let ct = aes_gcm_encrypt(&params, b"CryptoPAL AEAD").unwrap();
    let pt = aes_gcm_decrypt(&params, ct.as_bytes()).unwrap();
    assert_eq!(pt.as_bytes(), b"CryptoPAL AEAD");
}

#[test]
fn smoke_chacha20_poly1305_roundtrip() {
    use cryptopal_core::symmetric::{
        chacha20_poly1305_decrypt, chacha20_poly1305_encrypt, ChaCha20Poly1305Params,
    };

    let params = ChaCha20Poly1305Params {
        key: [0x42; 32],
        nonce: [0x09; 12],
        aad: b"aad".to_vec(),
    };
    let ct = chacha20_poly1305_encrypt(&params, b"hello aead").unwrap();
    let pt = chacha20_poly1305_decrypt(&params, ct.as_bytes()).unwrap();
    assert_eq!(pt.as_bytes(), b"hello aead");
}

#[test]
fn smoke_poly1305_mac() {
    use cryptopal_core::mac::poly1305::poly1305_mac;

    let key = [0x11u8; 32];
    let tag = poly1305_mac(b"CryptoPAL poly1305", &key);
    assert_eq!(tag, poly1305_mac(b"CryptoPAL poly1305", &key));
    assert_ne!(tag, poly1305_mac(b"tampered", &key));
}

#[test]
fn smoke_ed25519_sign_verify() {
    use cryptopal_core::sign::{ed25519_generate, ed25519_sign, ed25519_verify};

    let kp = ed25519_generate().unwrap();
    let sig = ed25519_sign(&kp.private, b"signed");
    ed25519_verify(&kp.public, b"signed", &sig).unwrap();
}

#[test]
fn smoke_ecdsa_p256_sign_verify() {
    use cryptopal_core::sign::{ecdsa_p256_generate, ecdsa_p256_sign, ecdsa_p256_verify};

    let kp = ecdsa_p256_generate().unwrap();
    let sig = ecdsa_p256_sign(&kp.private, b"ecdsa-msg").unwrap();
    ecdsa_p256_verify(&kp.public, b"ecdsa-msg", &sig).unwrap();
}

#[test]
fn smoke_rsa_oaep_roundtrip() {
    use cryptopal_core::asymmetric::{rsa_generate, rsa_oaep_decrypt, rsa_oaep_encrypt};

    let generated = rsa_generate(1024, 65537).unwrap();
    let msg = b"oaep";
    let ct = rsa_oaep_encrypt(&generated.pair.public, msg).unwrap();
    let pt = rsa_oaep_decrypt(&generated.pair.private, ct.as_bytes()).unwrap();
    assert_eq!(pt.as_bytes(), msg);
}

#[test]
fn smoke_pem_roundtrip() {
    use cryptopal_core::encoding::pem::{pem_decode, pem_encode};

    let der = b"\x30\x0d\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01\x05\x00";
    let pem = pem_encode("RSA PUBLIC KEY", der);
    let (label, back) = pem_decode(&pem).unwrap();
    assert_eq!(label, "RSA PUBLIC KEY");
    assert_eq!(back, der);
}

#[test]
fn smoke_scrypt_and_argon2() {
    use cryptopal_core::kdf::{argon2id_derive, scrypt_derive, Argon2Params, ScryptCost};

    let s1 = scrypt_derive(
        b"password",
        b"salt",
        ScryptCost {
            log_n: 10,
            r: 8,
            p: 1,
        },
        32,
    )
    .unwrap();
    assert_eq!(s1.as_bytes().len(), 32);

    let s2 = argon2id_derive(
        b"password",
        b"saltbytes!",
        Argon2Params {
            memory_kib: 1024,
            iterations: 1,
            parallelism: 1,
        },
        32,
    )
    .unwrap();
    assert_eq!(s2.as_bytes().len(), 32);
}

#[test]
fn smoke_x25519_ecdh() {
    use cryptopal_core::asymmetric::{
        ecdh_p256_generate, ecdh_p256_shared, x25519_generate, x25519_shared,
    };

    let alice = x25519_generate().unwrap();
    let bob = x25519_generate().unwrap();
    let s1 = x25519_shared(&alice.private, &bob.public).unwrap();
    let s2 = x25519_shared(&bob.private, &alice.public).unwrap();
    assert_eq!(s1, s2);

    let a = ecdh_p256_generate().unwrap();
    let b = ecdh_p256_generate().unwrap();
    let e1 = ecdh_p256_shared(&a.private, &b.public).unwrap();
    let e2 = ecdh_p256_shared(&b.private, &a.public).unwrap();
    assert_eq!(e1, e2);
}

#[test]
fn smoke_gcm_nonce_reuse_detection() {
    use cryptopal_core::symmetric::{
        aes_gcm_encrypt_tracked, AesGcmParams, GcmNonceTracker,
    };
    use cryptopal_core::types::{Key, KeyAlgorithm};

    let key = Key::new(KeyAlgorithm::Aes128, &[0x11; 16]).unwrap();
    let nonce = [0x22; 12];
    let params = AesGcmParams {
        key,
        nonce,
        aad: Vec::new(),
    };
    let mut tracker = GcmNonceTracker::new();
    aes_gcm_encrypt_tracked(&mut tracker, &params, b"once").unwrap();
    let err = aes_gcm_encrypt_tracked(&mut tracker, &params, b"twice").unwrap_err();
    assert!(matches!(err, cryptopal_core::error::CryptopalError::Aead { .. }));
}

#[test]
fn smoke_pkcs8_rsa_roundtrip() {
    use cryptopal_core::asymmetric::rsa_generate;
    use cryptopal_core::encoding::der::{
        rsa_private_key_from_pkcs8_der, rsa_private_key_to_pkcs8_der,
    };

    let generated = rsa_generate(1024, 65537).unwrap();
    let pkcs8 = rsa_private_key_to_pkcs8_der(
        &generated.pair.private,
        &generated.p,
        &generated.q,
    )
    .unwrap();
    let parsed = rsa_private_key_from_pkcs8_der(&pkcs8).unwrap();
    assert_eq!(parsed.key.n, generated.pair.public.n);
    assert_eq!(parsed.key.e, generated.pair.public.e);
    assert_eq!(parsed.key.d, generated.pair.private.d);
    assert_eq!(parsed.p, generated.p);
    assert_eq!(parsed.q, generated.q);
}

#[test]
fn smoke_spki_and_curve_pkcs8_roundtrip() {
    use cryptopal_core::asymmetric::{ecdh_p256_generate, x25519_generate};
    use cryptopal_core::encoding::der::{
        ed25519_private_key_from_pkcs8_der, ed25519_private_key_to_pkcs8_der,
        ed25519_public_key_from_spki_der, ed25519_public_key_to_spki_der,
        ecdh_p256_public_key_from_spki_der, ecdh_p256_public_key_to_spki_der,
        rsa_public_key_from_spki_der, rsa_public_key_to_spki_der,
        x25519_private_key_from_pkcs8_der, x25519_private_key_to_pkcs8_der,
        x25519_public_key_from_spki_der, x25519_public_key_to_spki_der,
    };
    use cryptopal_core::sign::ed25519_generate;

    let rsa = cryptopal_core::asymmetric::rsa_generate(1024, 65537).unwrap();
    let spki = rsa_public_key_to_spki_der(&rsa.pair.public).unwrap();
    let back = rsa_public_key_from_spki_der(&spki).unwrap();
    assert_eq!(back.n, rsa.pair.public.n);
    assert_eq!(back.e, rsa.pair.public.e);

    let ed = ed25519_generate().unwrap();
    let ed_spki = ed25519_public_key_to_spki_der(&ed.public);
    let ed_back = ed25519_public_key_from_spki_der(&ed_spki).unwrap();
    assert_eq!(ed_back, ed.public);
    let ed_pkcs8 = ed25519_private_key_to_pkcs8_der(&ed.private);
    let ed_seed = ed25519_private_key_from_pkcs8_der(&ed_pkcs8).unwrap();
    assert_eq!(ed_seed, ed.private);

    let x = x25519_generate().unwrap();
    let x_spki = x25519_public_key_to_spki_der(&x.public);
    let x_back = x25519_public_key_from_spki_der(&x_spki).unwrap();
    assert_eq!(x_back, x.public);
    let x_pkcs8 = x25519_private_key_to_pkcs8_der(&x.private);
    let x_priv = x25519_private_key_from_pkcs8_der(&x_pkcs8).unwrap();
    assert_eq!(x_priv, x.private);

    let p256 = ecdh_p256_generate().unwrap();
    let p_spki = ecdh_p256_public_key_to_spki_der(&p256.public);
    let p_back = ecdh_p256_public_key_from_spki_der(&p_spki).unwrap();
    assert_eq!(p_back, p256.public);
}
