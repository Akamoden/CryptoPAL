use cryptopal_core::{
    analyze,
    asymmetric::{self, parse_hex, to_hex, DhParams, EcdhP256PrivateKey, EcdhP256PublicKey, X25519PrivateKey, X25519PublicKey},
    classic,
    encoding::{self, der, pem},
    error::CryptopalError,
    hash::{self, HashAlgorithm},
    kdf::{self, Argon2Params, ScryptCost},
    mac::{self, MacAlgorithm},
    oracle::{CbcPaddingLabOracle, EcbLabOracle},
    padding::{pkcs7_pad, pkcs7_unpad},
    pipeline::{format_print_step, parse_pipeline, step_preview, PipelineStep},
    sign::{self, EcdsaP256PrivateKey, EcdsaP256PublicKey, EcdsaP256Signature, Ed25519PrivateKey, Ed25519PublicKey, Ed25519Signature},
    symmetric::{
        aes_block, aes_gcm_decrypt, aes_gcm_decrypt_tracked, aes_gcm_encrypt, aes_gcm_encrypt_tracked,
        chacha20_poly1305_decrypt, chacha20_poly1305_encrypt, AeadAlgorithm, AesBlockParams,
        AesGcmParams, BlockMode, ChaCha20Poly1305Params, CipherDirection, GcmNonceTracker,
        PaddingMode,
    },
    types::{Iv, Key, KeyAlgorithm},
};
use cryptopal_core::grep;
use std::io::{self, BufRead, Write};
use std::sync::{Mutex, OnceLock};

static GCM_NONCE_TRACKER: OnceLock<Mutex<GcmNonceTracker>> = OnceLock::new();

fn gcm_tracker() -> &'static Mutex<GcmNonceTracker> {
    GCM_NONCE_TRACKER.get_or_init(|| Mutex::new(GcmNonceTracker::new()))
}

fn main() -> Result<(), CryptopalError> {
    let Some(path) = std::env::args().nth(1) else {
        eprintln!("usage: cryptopal <file>");
        std::process::exit(1);
    };
    let data = std::fs::read(&path)?;
    let report = analyze::analyze(&data);

    println!("CryptoPAL — cryptanalysis workbench");
    println!("file:    {path}");
    println!("type:    {}", report.file_type.label());
    println!("size:    {} bytes", report.size);
    println!(
        "entropy: {:.2} / 8.00  [{}]",
        report.entropy, report.entropy_label
    );
    println!();
    print_menu();

    let stdin = io::stdin();
    let mut scratch: Option<Vec<u8>> = None;

    loop {
        match &scratch {
            Some(s) => print!("\n[scratch: {} bytes]> ", s.len()),
            None => print!("\n> "),
        }
        io::stdout().flush()?;

        let mut line = String::new();
        stdin.lock().read_line(&mut line)?;

        let working = scratch.as_deref().unwrap_or(&data);

        match line.trim() {
            "hex" => print!("{}", analyze::hex_preview(working, 32)),
            "strings" => {
                for s in analyze::extract_strings(working, 4) {
                    println!("{s}");
                }
            }
            "entropy" => println!("{:.4}", analyze::entropy(working)),
            "freq" => {
                for (byte, count) in analyze::byte_frequency(working).iter().take(16) {
                    let display = if (*byte as char).is_ascii_graphic() {
                        format!("{:?}", *byte as char)
                    } else {
                        "   ".to_owned()
                    };
                    println!("  0x{byte:02x}  {display}  {count}");
                }
            }
            "blocks" => {
                let blocks = analyze::high_entropy_blocks(working, 256, 7.0);
                if blocks.is_empty() {
                    println!("  no high-entropy blocks found");
                } else {
                    for (offset, score) in blocks {
                        println!("  offset 0x{offset:08x}  entropy {score:.2}");
                    }
                }
            }
            "xor" => {
                let sample = &working[..working.len().min(4096)];
                let hits = classic::xor_search(sample);
                if hits.is_empty() {
                    println!("  no promising xor keys found");
                } else {
                    for hit in hits {
                        println!(
                            "  key 0x{:02x}  printable ratio {:.2}",
                            hit.key, hit.printable_ratio
                        );
                    }
                }
            }
            "hamming" => {
                print!("  compare with (hex): ");
                io::stdout().flush()?;
                let mut other = String::new();
                stdin.lock().read_line(&mut other)?;
                match encoding::hex_decode(other.trim().trim_start_matches("0x").as_bytes()) {
                    Err(e) => println!("  decode error: {e}"),
                    Ok(b) => match classic::hamming_distance(working, &b) {
                        Err(e) => println!("  error: {e}"),
                        Ok(dist) => println!("  hamming distance: {dist} bits"),
                    },
                }
            }
            "rxor" => {
                print!("  format (hex / b64 / raw): ");
                io::stdout().flush()?;
                let mut fmt = String::new();
                stdin.lock().read_line(&mut fmt)?;
                match encoding::decode_format(working, fmt.trim()) {
                    Err(e) => println!("  error: {e}"),
                    Ok(bytes) => match run_rxor(bytes.as_bytes()) {
                        Ok(result) => {
                            let key_display = String::from_utf8_lossy(result.key.as_bytes());
                            let preview = preview_ascii(result.plaintext.as_bytes(), 120);
                            println!("  key size:  {}", result.key_size);
                            println!("  key hex:   {}", encoding::hex_encode(result.key.as_bytes()));
                            println!("  key ascii: {key_display:?}");
                            println!("  score:     {:.4}", result.score);
                            println!("  plaintext: {preview}");
                            scratch = Some(result.plaintext.into_vec());
                            println!("  [saved plaintext to scratch]");
                        }
                        Err(e) => println!("  error: {e}"),
                    },
                }
            }
            "ecb" => {
                print!("  block size (default 16): ");
                io::stdout().flush()?;
                let mut bs = String::new();
                stdin.lock().read_line(&mut bs)?;
                let block_size = if bs.trim().is_empty() {
                    16
                } else {
                    match bs.trim().parse::<usize>() {
                        Ok(n) if n > 0 => n,
                        _ => {
                            println!("  invalid block size");
                            continue;
                        }
                    }
                };
                let det = classic::detect_ecb(working, block_size);
                println!("  block size:       {}", det.block_size);
                println!("  total blocks:     {}", det.total_blocks);
                println!("  unique blocks:    {}", det.unique_blocks);
                println!("  duplicate blocks: {}", det.duplicate_blocks);
                println!("  confidence:       {:.2}%", det.confidence * 100.0);
                println!(
                    "  likely ECB:       {}",
                    if det.likely_ecb { "yes" } else { "no" }
                );
                if det.likely_ecb {
                    for (offset, note) in classic::duplicate_block_offsets(working, block_size) {
                        println!("  offset 0x{offset:08x}  {note}");
                    }
                }
            }
            "lab-ecb" => {
                print!("  hidden secret (plaintext): ");
                io::stdout().flush()?;
                let mut secret = String::new();
                stdin.lock().read_line(&mut secret)?;
                let secret = secret.trim();
                if secret.is_empty() {
                    println!("  secret cannot be empty");
                } else {
                    match run_lab_ecb(secret.as_bytes()) {
                        Ok(recovered) => {
                            let ok = recovered.as_slice() == secret.as_bytes();
                            println!("  recovered: {}", String::from_utf8_lossy(recovered.as_slice()));
                            println!("  match:     {}", if ok { "yes" } else { "no" });
                        }
                        Err(e) => println!("  error: {e}"),
                    }
                }
            }
            "lab-po" => {
                print!("  hidden secret (plaintext): ");
                io::stdout().flush()?;
                let mut secret = String::new();
                stdin.lock().read_line(&mut secret)?;
                let secret = secret.trim();
                print!("  attacker prefix (blank for none): ");
                io::stdout().flush()?;
                let mut prefix = String::new();
                stdin.lock().read_line(&mut prefix)?;
                if secret.is_empty() {
                    println!("  secret cannot be empty");
                } else {
                    match run_lab_padding_oracle(secret.as_bytes(), prefix.trim().as_bytes()) {
                        Ok(recovered) => {
                            let ok = recovered.as_slice() == secret.as_bytes();
                            println!("  recovered: {}", String::from_utf8_lossy(recovered.as_slice()));
                            println!("  match:     {}", if ok { "yes" } else { "no" });
                        }
                        Err(e) => println!("  error: {e}"),
                    }
                }
            }
            "enc" => {
                let findings = grep::detect_encodings(working);
                if findings.is_empty() {
                    println!("  nothing notable detected");
                } else {
                    for f in findings {
                        println!("{f}");
                    }
                }
            }
            "grep" => {
                print!("  pattern: ");
                io::stdout().flush()?;
                let mut pat = String::new();
                stdin.lock().read_line(&mut pat)?;
                match grep::regex_search(working, pat.trim()) {
                    Ok(matches) => {
                        for m in &matches {
                            println!("  {m}");
                        }
                        println!("  ({} matches)", matches.len());
                    }
                    Err(e) => println!("  invalid pattern: {e}"),
                }
            }
            "pad" => {
                match pkcs7_pad(working, 16) {
                    Ok(padded) => {
                        println!("  [saved to scratch: {} bytes]", padded.as_bytes().len());
                        scratch = Some(padded.into_vec());
                    }
                    Err(e) => println!("  error: {e}"),
                }
            }
            "unpad" => match pkcs7_unpad(working, 16) {
                Ok(unpadded) => {
                    println!("  [saved to scratch: {} bytes]", unpadded.as_bytes().len());
                    scratch = Some(unpadded.into_vec());
                }
                Err(e) => println!("  error: {e}"),
            },
            "aes" => match run_aes_command(working, &stdin) {
                Ok(result) => {
                    println!("  [saved to scratch: {} bytes]", result.len());
                    scratch = Some(result);
                }
                Err(e) => println!("  error: {e}"),
            },
            "convert" => {
                print!("  pipeline (e.g. xor:2f,>hex  or  xors:ICE,>hex): ");
                io::stdout().flush()?;
                let mut pipe = String::new();
                stdin.lock().read_line(&mut pipe)?;
                match run_interactive_pipeline(working, pipe.trim(), &stdin) {
                    Ok(result) => {
                        println!("  [saved to scratch: {} bytes]", result.len());
                        scratch = Some(result);
                    }
                    Err(e) => println!("  error: {e}"),
                }
            }
            "brute" => {
                print!("  mode (single / lines): ");
                io::stdout().flush()?;
                let mut mode = String::new();
                stdin.lock().read_line(&mut mode)?;

                print!("  format (hex / b64 / raw): ");
                io::stdout().flush()?;
                let mut fmt = String::new();
                stdin.lock().read_line(&mut fmt)?;
                let fmt = fmt.trim();

                if mode.trim() == "lines" {
                    let text = String::from_utf8_lossy(working);
                    let lines: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
                    println!("  processing {} lines...\n", lines.len());
                    for (i, line) in lines.iter().enumerate() {
                        match encoding::decode_format(line.trim().as_bytes(), fmt) {
                            Err(_) => println!("  line {:>4}: decode error", i + 1),
                            Ok(bytes) => {
                                let results = classic::xor_brute(bytes.as_bytes(), 1);
                                if let Some(hit) = results.into_iter().next()
                                    && hit.score.value() > 0.0
                                {
                                    let preview = preview_ascii(hit.plaintext.as_bytes(), 72);
                                    println!(
                                        "  line {:>4}: [0x{:02x} {:.2}] {preview}",
                                        i + 1,
                                        hit.key,
                                        hit.score.value()
                                    );
                                }
                            }
                        }
                    }
                } else {
                    match encoding::decode_format(working, fmt) {
                        Err(e) => println!("  error: {e}"),
                        Ok(bytes) => {
                            let results = classic::xor_brute(bytes.as_bytes(), 5);
                            if results.iter().all(|h| h.score.value() == 0.0) {
                                println!("  no plausible English results found");
                            } else {
                                for (rank, hit) in results.iter().enumerate() {
                                    let preview = preview_ascii(hit.plaintext.as_bytes(), 80);
                                    println!(
                                        "  #{} key 0x{:02x}  score {:.2}",
                                        rank + 1,
                                        hit.key,
                                        hit.score.value()
                                    );
                                    println!("     {preview}");
                                }
                            }
                        }
                    }
                }
            }
            "xenc" => {
                print!("  mode (single / lines): ");
                io::stdout().flush()?;
                let mut mode = String::new();
                stdin.lock().read_line(&mut mode)?;

                print!("  key (plain string, e.g. yoyo): ");
                io::stdout().flush()?;
                let mut key_str = String::new();
                stdin.lock().read_line(&mut key_str)?;
                let key: Vec<u8> = key_str.trim().as_bytes().to_vec();

                print!("  input format (hex / b64 / raw): ");
                io::stdout().flush()?;
                let mut in_fmt = String::new();
                stdin.lock().read_line(&mut in_fmt)?;
                let in_fmt = in_fmt.trim();

                print!("  output (hex / b64 / ascii): ");
                io::stdout().flush()?;
                let mut out_fmt = String::new();
                stdin.lock().read_line(&mut out_fmt)?;
                let out_fmt = out_fmt.trim();

                if key.is_empty() {
                    println!("  key cannot be empty");
                } else if mode.trim() == "lines" {
                    let text = String::from_utf8_lossy(working).into_owned();
                    let lines: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
                    println!(
                        "  encoding {} lines with key {:?}...\n",
                        lines.len(),
                        key_str.trim()
                    );
                    for (i, line) in lines.iter().enumerate() {
                        match encoding::decode_format(line.trim().as_bytes(), in_fmt) {
                            Err(e) => println!("  line {:>4}: decode error — {e}", i + 1),
                            Ok(bytes) => {
                                let encoded = classic::xor_apply(bytes.as_bytes(), &key);
                                println!(
                                    "  line {:>4}: {}",
                                    i + 1,
                                    encoding::format_output(encoded.as_bytes(), out_fmt)
                                );
                            }
                        }
                    }
                } else {
                    match encoding::decode_format(working, in_fmt) {
                        Err(e) => println!("  error: {e}"),
                        Ok(bytes) => {
                            let encoded = classic::xor_apply(bytes.as_bytes(), &key);
                            println!("  {}", encoding::format_output(encoded.as_bytes(), out_fmt));
                            println!("  [saved to scratch: {} bytes]", encoded.as_bytes().len());
                            scratch = Some(encoded.into_vec());
                        }
                    }
                }
            }
            "rsa-key" => {
                if let Err(e) = run_rsa_key(&stdin) {
                    println!("  error: {e}");
                }
            }
            "rsa-enc" | "rsa-dec" => {
                let encrypt = line.trim() == "rsa-enc";
                match run_rsa_crypt(working, encrypt, &stdin) {
                    Ok(result) => {
                        println!("  [saved to scratch: {} bytes]", result.len());
                        scratch = Some(result);
                    }
                    Err(e) => println!("  error: {e}"),
                }
            }
            "dh" => match run_dh(&stdin) {
                Ok(shared) => println!("  shared secret: {shared}"),
                Err(e) => println!("  error: {e}"),
            },
            "x25519" => match run_x25519(&stdin) {
                Ok(out) => println!("{out}"),
                Err(e) => println!("  error: {e}"),
            },
            "ecdh-p256" => match run_ecdh_p256(&stdin) {
                Ok(out) => println!("{out}"),
                Err(e) => println!("  error: {e}"),
            },
            "hash" => match run_hash(working, &stdin) {
                Ok(digest) => {
                    println!("  digest: {digest}");
                    match encoding::hex_decode(digest.as_bytes()) {
                        Ok(bytes) => {
                            println!("  [saved to scratch: {} bytes]", bytes.len());
                            scratch = Some(bytes);
                        }
                        Err(e) => println!("  error: {e}"),
                    }
                }
                Err(e) => println!("  error: {e}"),
            },
            "hmac" => match run_hmac(working, &stdin) {
                Ok(tag) => {
                    println!("  tag: {tag}");
                    match encoding::hex_decode(tag.as_bytes()) {
                        Ok(bytes) => {
                            println!("  [saved to scratch: {} bytes]", bytes.len());
                            scratch = Some(bytes);
                        }
                        Err(e) => println!("  error: {e}"),
                    }
                }
                Err(e) => println!("  error: {e}"),
            },
            "pbkdf2" => match run_pbkdf2(working, &stdin) {
                Ok(dk) => {
                    println!("  dk: {}", encoding::hex_encode(&dk));
                    scratch = Some(dk);
                    println!("  [saved to scratch: {} bytes]", scratch.as_ref().map_or(0, Vec::len));
                }
                Err(e) => println!("  error: {e}"),
            },
            "hkdf" => match run_hkdf(working, &stdin) {
                Ok(okm) => {
                    println!("  okm: {}", encoding::hex_encode(&okm));
                    scratch = Some(okm);
                    println!("  [saved to scratch: {} bytes]", scratch.as_ref().map_or(0, Vec::len));
                }
                Err(e) => println!("  error: {e}"),
            },
            "aead" => match run_aead(working, &stdin) {
                Ok(result) => {
                    scratch = Some(result);
                    println!("  [saved to scratch: {} bytes]", scratch.as_ref().map_or(0, Vec::len));
                }
                Err(e) => println!("  error: {e}"),
            },
            "ed25519" => match run_ed25519(working, &stdin) {
                Ok(out) => println!("{out}"),
                Err(e) => println!("  error: {e}"),
            },
            "ecdsa" => match run_ecdsa(working, &stdin) {
                Ok(out) => println!("{out}"),
                Err(e) => println!("  error: {e}"),
            },
            "rsa-oaep" => match run_rsa_oaep(working, &stdin) {
                Ok(result) => {
                    scratch = Some(result);
                    println!("  [saved to scratch: {} bytes]", scratch.as_ref().map_or(0, Vec::len));
                }
                Err(e) => println!("  error: {e}"),
            },
            "rsa-pss" => match run_rsa_pss(working, &stdin) {
                Ok(out) => println!("{out}"),
                Err(e) => println!("  error: {e}"),
            },
            "rsa-gen" => match run_rsa_gen(&stdin) {
                Ok(out) => println!("{out}"),
                Err(e) => println!("  error: {e}"),
            },
            "pem" => match run_pem(working, &stdin) {
                Ok(out) => println!("{out}"),
                Err(e) => println!("  error: {e}"),
            },
            "pkcs8" => match run_pkcs8(working, &stdin) {
                Ok(out) => println!("{out}"),
                Err(e) => println!("  error: {e}"),
            },
            "spki" => match run_spki(working, &stdin) {
                Ok(out) => println!("{out}"),
                Err(e) => println!("  error: {e}"),
            },
            "scrypt" => match run_scrypt(working, &stdin) {
                Ok(dk) => {
                    println!("  dk: {}", encoding::hex_encode(&dk));
                    scratch = Some(dk);
                }
                Err(e) => println!("  error: {e}"),
            },
            "argon2" => match run_argon2(working, &stdin) {
                Ok(dk) => {
                    println!("  dk: {}", encoding::hex_encode(&dk));
                    scratch = Some(dk);
                }
                Err(e) => println!("  error: {e}"),
            },
            "clear" => {
                scratch = None;
                if let Ok(mut tracker) = gcm_tracker().lock() {
                    tracker.reset();
                }
                println!("  scratch cleared — back to file data");
            }
            "help" => print_menu(),
            "q" | "quit" => break,
            "" => {}
            _ => println!("  unknown command — type 'help'"),
        }
    }

    Ok(())
}

fn run_lab_ecb(secret: &[u8]) -> Result<Vec<u8>, CryptopalError> {
    println!("  spinning up ECB lab oracle (Set 2 #14)...");
    let oracle = EcbLabOracle::random(secret)?;
    println!("  attacking byte-at-a-time ({} bytes)...", secret.len());
    let recovered = oracle.recover_secret()?;
    Ok(recovered.into_vec())
}

fn run_lab_padding_oracle(secret: &[u8], prefix: &[u8]) -> Result<Vec<u8>, CryptopalError> {
    println!("  spinning up CBC padding oracle lab (Set 2 #16 / Set 3 #17)...");
    let oracle = CbcPaddingLabOracle::random(secret)?;
    println!("  attacking via padding oracle ({} bytes)...", secret.len());
    let recovered = oracle.recover_secret_with_prefix(prefix)?;
    Ok(recovered.into_vec())
}

fn run_rsa_key(stdin: &io::Stdin) -> Result<(), CryptopalError> {
    print!("  p (hex): ");
    io::stdout().flush()?;
    let mut p_hex = String::new();
    stdin.lock().read_line(&mut p_hex)?;

    print!("  q (hex): ");
    io::stdout().flush()?;
    let mut q_hex = String::new();
    stdin.lock().read_line(&mut q_hex)?;

    print!("  e (decimal, default 65537): ");
    io::stdout().flush()?;
    let mut e_str = String::new();
    stdin.lock().read_line(&mut e_str)?;
    let e: u64 = if e_str.trim().is_empty() {
        65537
    } else {
        e_str.trim().parse().map_err(|_| CryptopalError::InvalidFormat {
            message: "e must be a decimal integer".to_owned(),
        })?
    };

    let p = parse_hex(p_hex.trim())?;
    let q = parse_hex(q_hex.trim())?;
    let pair = asymmetric::rsa_from_primes(&p, &q, e)?;

    println!("  n: {}", to_hex(&pair.public.n));
    println!("  e: {}", to_hex(&pair.public.e));
    println!("  d: {}", to_hex(&pair.private.d));
    Ok(())
}

fn run_rsa_crypt(working: &[u8], encrypt: bool, stdin: &io::Stdin) -> Result<Vec<u8>, CryptopalError> {
    print!("  n (hex): ");
    io::stdout().flush()?;
    let mut n_hex = String::new();
    stdin.lock().read_line(&mut n_hex)?;

    print!("  e (hex, encrypt) or d (hex, decrypt): ");
    io::stdout().flush()?;
    let mut exp_hex = String::new();
    stdin.lock().read_line(&mut exp_hex)?;

    print!("  input format (hex / b64 / raw): ");
    io::stdout().flush()?;
    let mut in_fmt = String::new();
    stdin.lock().read_line(&mut in_fmt)?;

    print!("  output (hex / b64 / ascii): ");
    io::stdout().flush()?;
    let mut out_fmt = String::new();
    stdin.lock().read_line(&mut out_fmt)?;

    let n = parse_hex(n_hex.trim())?;
    let exp = parse_hex(exp_hex.trim())?;
    let input = encoding::decode_format(working, in_fmt.trim())?;

    let out = if encrypt {
        let public = asymmetric::RsaPublicKey { n, e: exp };
        asymmetric::rsa_encrypt(&public, input.as_bytes())?
    } else {
        let private = asymmetric::RsaPrivateKey {
            n,
            d: exp,
            e: parse_hex("10001")?,
        };
        asymmetric::rsa_decrypt(&private, input.as_bytes())?
    };

    println!("  {}", encoding::format_output(out.as_bytes(), out_fmt.trim()));
    Ok(out.into_vec())
}

fn run_dh(stdin: &io::Stdin) -> Result<String, CryptopalError> {
    print!("  p (hex): ");
    io::stdout().flush()?;
    let mut p_hex = String::new();
    stdin.lock().read_line(&mut p_hex)?;

    print!("  g (hex): ");
    io::stdout().flush()?;
    let mut g_hex = String::new();
    stdin.lock().read_line(&mut g_hex)?;

    print!("  your private key (hex): ");
    io::stdout().flush()?;
    let mut a_hex = String::new();
    stdin.lock().read_line(&mut a_hex)?;

    print!("  peer public value (hex): ");
    io::stdout().flush()?;
    let mut b_hex = String::new();
    stdin.lock().read_line(&mut b_hex)?;

    let params = DhParams::from_hex(p_hex.trim(), g_hex.trim())?;
    let private = parse_hex(a_hex.trim())?;
    let peer = parse_hex(b_hex.trim())?;
    Ok(asymmetric::dh_shared_hex(&params, &private, &peer))
}

fn run_x25519(stdin: &io::Stdin) -> Result<String, CryptopalError> {
    print!("  action (gen / shared): ");
    io::stdout().flush()?;
    let mut action = String::new();
    stdin.lock().read_line(&mut action)?;
    match action.trim() {
        "gen" => {
            let kp = asymmetric::x25519_generate()?;
            Ok(format!(
                "  private: {}\n  public: {}",
                encoding::hex_encode(kp.private.as_bytes()),
                encoding::hex_encode(kp.public.as_bytes())
            ))
        }
        "shared" => {
            print!("  your private key (hex): ");
            io::stdout().flush()?;
            let mut priv_hex = String::new();
            stdin.lock().read_line(&mut priv_hex)?;
            print!("  peer public key (hex): ");
            io::stdout().flush()?;
            let mut peer_hex = String::new();
            stdin.lock().read_line(&mut peer_hex)?;
            let private = X25519PrivateKey::from_hex(priv_hex.trim())?;
            let peer = X25519PublicKey::from_hex(peer_hex.trim())?;
            Ok(format!(
                "  shared secret: {}",
                asymmetric::x25519_shared_hex(&private, &peer)?
            ))
        }
        _ => Err(CryptopalError::InvalidFormat {
            message: "action must be gen or shared".to_owned(),
        }),
    }
}

fn run_ecdh_p256(stdin: &io::Stdin) -> Result<String, CryptopalError> {
    print!("  action (gen / shared): ");
    io::stdout().flush()?;
    let mut action = String::new();
    stdin.lock().read_line(&mut action)?;
    match action.trim() {
        "gen" => {
            let kp = asymmetric::ecdh_p256_generate()?;
            Ok(format!(
                "  private: {}\n  public: {}",
                encoding::hex_encode(kp.private.as_bytes()),
                encoding::hex_encode(kp.public.as_bytes())
            ))
        }
        "shared" => {
            print!("  your private key (hex): ");
            io::stdout().flush()?;
            let mut priv_hex = String::new();
            stdin.lock().read_line(&mut priv_hex)?;
            print!("  peer public key (hex): ");
            io::stdout().flush()?;
            let mut peer_hex = String::new();
            stdin.lock().read_line(&mut peer_hex)?;
            let private = EcdhP256PrivateKey::from_hex(priv_hex.trim())?;
            let peer = EcdhP256PublicKey::from_hex(peer_hex.trim())?;
            Ok(format!(
                "  shared secret: {}",
                asymmetric::ecdh_p256_shared_hex(&private, &peer)?
            ))
        }
        _ => Err(CryptopalError::InvalidFormat {
            message: "action must be gen or shared".to_owned(),
        }),
    }
}

fn run_hash(working: &[u8], stdin: &io::Stdin) -> Result<String, CryptopalError> {
    print!("  algorithm (md5 / sha1 / sha256): ");
    io::stdout().flush()?;
    let mut alg = String::new();
    stdin.lock().read_line(&mut alg)?;
    let algorithm: HashAlgorithm = alg.trim().parse()?;

    print!("  input format (hex / b64 / raw): ");
    io::stdout().flush()?;
    let mut in_fmt = String::new();
    stdin.lock().read_line(&mut in_fmt)?;
    let input = encoding::decode_format(working, in_fmt.trim())?;

    Ok(hash::hash_hex(algorithm, input.as_bytes()))
}

fn run_hmac(working: &[u8], stdin: &io::Stdin) -> Result<String, CryptopalError> {
    print!("  algorithm (hmac-md5 / hmac-sha1 / hmac-sha256): ");
    io::stdout().flush()?;
    let mut alg = String::new();
    stdin.lock().read_line(&mut alg)?;
    let algorithm: MacAlgorithm = alg.trim().parse()?;

    print!("  key (hex): ");
    io::stdout().flush()?;
    let mut key_hex = String::new();
    stdin.lock().read_line(&mut key_hex)?;
    let key = encoding::hex_decode(key_hex.trim().trim_start_matches("0x").as_bytes())?;

    print!("  input format (hex / b64 / raw): ");
    io::stdout().flush()?;
    let mut in_fmt = String::new();
    stdin.lock().read_line(&mut in_fmt)?;
    let input = encoding::decode_format(working, in_fmt.trim())?;

    let tag = mac::hmac(algorithm, &key, input.as_bytes());
    Ok(encoding::hex_encode(tag.as_bytes()))
}

fn run_pbkdf2(working: &[u8], stdin: &io::Stdin) -> Result<Vec<u8>, CryptopalError> {
    print!("  password format (hex / b64 / raw): ");
    io::stdout().flush()?;
    let mut pw_fmt = String::new();
    stdin.lock().read_line(&mut pw_fmt)?;
    let password = encoding::decode_format(working, pw_fmt.trim())?;

    print!("  salt (hex): ");
    io::stdout().flush()?;
    let mut salt_hex = String::new();
    stdin.lock().read_line(&mut salt_hex)?;
    let salt = encoding::hex_decode(salt_hex.trim().trim_start_matches("0x").as_bytes())?;

    print!("  iterations (default 10000): ");
    io::stdout().flush()?;
    let mut iters = String::new();
    stdin.lock().read_line(&mut iters)?;
    let iterations: u32 = if iters.trim().is_empty() {
        10_000
    } else {
        iters.trim().parse().map_err(|_| CryptopalError::InvalidFormat {
            message: "iterations must be a positive integer".to_owned(),
        })?
    };

    print!("  derived key length in bytes (default 32): ");
    io::stdout().flush()?;
    let mut len_str = String::new();
    stdin.lock().read_line(&mut len_str)?;
    let dk_len: usize = if len_str.trim().is_empty() {
        32
    } else {
        len_str.trim().parse().map_err(|_| CryptopalError::InvalidFormat {
            message: "dk length must be a positive integer".to_owned(),
        })?
    };

    Ok(kdf::pbkdf2_hmac_sha256(password.as_bytes(), &salt, iterations, dk_len)?.into_vec())
}

fn run_hkdf(working: &[u8], stdin: &io::Stdin) -> Result<Vec<u8>, CryptopalError> {
    print!("  IKM format (hex / b64 / raw): ");
    io::stdout().flush()?;
    let mut ikm_fmt = String::new();
    stdin.lock().read_line(&mut ikm_fmt)?;
    let ikm = encoding::decode_format(working, ikm_fmt.trim())?;

    print!("  salt (hex, empty for default zeros): ");
    io::stdout().flush()?;
    let mut salt_hex = String::new();
    stdin.lock().read_line(&mut salt_hex)?;
    let salt = if salt_hex.trim().is_empty() {
        None
    } else {
        Some(encoding::hex_decode(
            salt_hex.trim().trim_start_matches("0x").as_bytes(),
        )?)
    };

    print!("  info (hex): ");
    io::stdout().flush()?;
    let mut info_hex = String::new();
    stdin.lock().read_line(&mut info_hex)?;
    let info = if info_hex.trim().is_empty() {
        Vec::new()
    } else {
        encoding::hex_decode(info_hex.trim().trim_start_matches("0x").as_bytes())?
    };

    print!("  output length in bytes (default 32): ");
    io::stdout().flush()?;
    let mut len_str = String::new();
    stdin.lock().read_line(&mut len_str)?;
    let length: usize = if len_str.trim().is_empty() {
        32
    } else {
        len_str.trim().parse().map_err(|_| CryptopalError::InvalidFormat {
            message: "length must be a positive integer".to_owned(),
        })?
    };

    let salt_ref = salt.as_deref();
    Ok(kdf::hkdf_sha256(salt_ref, ikm.as_bytes(), &info, length)?.into_vec())
}

fn run_aead(working: &[u8], stdin: &io::Stdin) -> Result<Vec<u8>, CryptopalError> {
    print!("  algorithm (aes128-gcm / aes256-gcm / chacha20-poly1305): ");
    io::stdout().flush()?;
    let mut alg = String::new();
    stdin.lock().read_line(&mut alg)?;
    let algorithm: AeadAlgorithm = alg.trim().parse()?;

    print!("  direction (enc / dec): ");
    io::stdout().flush()?;
    let mut dir = String::new();
    stdin.lock().read_line(&mut dir)?;
    let encrypt = dir.trim() == "enc";

    print!("  key (hex): ");
    io::stdout().flush()?;
    let mut key_hex = String::new();
    stdin.lock().read_line(&mut key_hex)?;
    let key_bytes = encoding::hex_decode(key_hex.trim().trim_start_matches("0x").as_bytes())?;

    print!("  nonce (hex, 12 bytes — random if empty on enc): ");
    io::stdout().flush()?;
    let mut nonce_hex = String::new();
    stdin.lock().read_line(&mut nonce_hex)?;

    let track_nonces = if matches!(algorithm, AeadAlgorithm::Aes128Gcm | AeadAlgorithm::Aes256Gcm) {
        print!("  track GCM nonces across session? (y/n): ");
        io::stdout().flush()?;
        let mut track = String::new();
        stdin.lock().read_line(&mut track)?;
        track.trim().eq_ignore_ascii_case("y")
    } else {
        false
    };

    print!("  aad (hex, optional): ");
    io::stdout().flush()?;
    let mut aad_hex = String::new();
    stdin.lock().read_line(&mut aad_hex)?;
    let aad = if aad_hex.trim().is_empty() {
        Vec::new()
    } else {
        encoding::hex_decode(aad_hex.trim().trim_start_matches("0x").as_bytes())?
    };

    print!("  input format (hex / b64 / raw): ");
    io::stdout().flush()?;
    let mut in_fmt = String::new();
    stdin.lock().read_line(&mut in_fmt)?;
    let input = encoding::decode_format(working, in_fmt.trim())?;

    match algorithm {
        AeadAlgorithm::Aes128Gcm | AeadAlgorithm::Aes256Gcm => {
            let key_alg = if algorithm == AeadAlgorithm::Aes128Gcm {
                KeyAlgorithm::Aes128
            } else {
                KeyAlgorithm::Aes256
            };
            let key = Key::new(key_alg, &key_bytes)?;
            let mut nonce = [0u8; 12];
            if encrypt {
                if nonce_hex.trim().is_empty() {
                    rand::fill(&mut nonce);
                } else {
                    let n = encoding::hex_decode(nonce_hex.trim().trim_start_matches("0x").as_bytes())?;
                    if n.len() != 12 {
                        return Err(CryptopalError::InvalidFormat {
                            message: "nonce must be 12 bytes".to_owned(),
                        });
                    }
                    nonce.copy_from_slice(&n);
                }
            } else {
                let n = encoding::hex_decode(nonce_hex.trim().trim_start_matches("0x").as_bytes())?;
                if n.len() != 12 {
                    return Err(CryptopalError::InvalidFormat {
                        message: "nonce must be 12 bytes".to_owned(),
                    });
                }
                nonce.copy_from_slice(&n);
            }
            let params = AesGcmParams { key, nonce, aad };
            if track_nonces {
                let mut tracker = gcm_tracker()
                    .lock()
                    .map_err(|_| CryptopalError::InvalidFormat {
                        message: "GCM nonce tracker lock poisoned".to_owned(),
                    })?;
                if encrypt {
                    Ok(aes_gcm_encrypt_tracked(&mut tracker, &params, input.as_bytes())?.into_vec())
                } else {
                    Ok(aes_gcm_decrypt_tracked(&mut tracker, &params, input.as_bytes())?.into_vec())
                }
            } else if encrypt {
                Ok(aes_gcm_encrypt(&params, input.as_bytes())?.into_vec())
            } else {
                Ok(aes_gcm_decrypt(&params, input.as_bytes())?.into_vec())
            }
        }
        AeadAlgorithm::ChaCha20Poly1305 => {
            if key_bytes.len() != 32 {
                return Err(CryptopalError::InvalidFormat {
                    message: "ChaCha20 key must be 32 bytes".to_owned(),
                });
            }
            let mut key = [0u8; 32];
            key.copy_from_slice(&key_bytes);
            let mut nonce = [0u8; 12];
            if encrypt {
                rand::fill(&mut nonce);
            } else {
                let n = encoding::hex_decode(nonce_hex.trim().trim_start_matches("0x").as_bytes())?;
                if n.len() != 12 {
                    return Err(CryptopalError::InvalidFormat {
                        message: "nonce must be 12 bytes".to_owned(),
                    });
                }
                nonce.copy_from_slice(&n);
            }
            let params = ChaCha20Poly1305Params { key, nonce, aad };
            if encrypt {
                Ok(chacha20_poly1305_encrypt(&params, input.as_bytes())?.into_vec())
            } else {
                Ok(chacha20_poly1305_decrypt(&params, input.as_bytes())?.into_vec())
            }
        }
    }
}

fn run_ed25519(working: &[u8], stdin: &io::Stdin) -> Result<String, CryptopalError> {
    print!("  action (gen / sign / verify): ");
    io::stdout().flush()?;
    let mut action = String::new();
    stdin.lock().read_line(&mut action)?;
    match action.trim() {
        "gen" => {
            let kp = sign::ed25519_generate()?;
            Ok(format!(
                "  seed: {}\n  public: {}",
                encoding::hex_encode(kp.private.as_bytes()),
                encoding::hex_encode(kp.public.as_bytes())
            ))
        }
        "sign" => {
            print!("  seed (hex): ");
            io::stdout().flush()?;
            let mut seed = String::new();
            stdin.lock().read_line(&mut seed)?;
            let private = Ed25519PrivateKey::from_hex(seed.trim())?;
            let sig = sign::ed25519_sign(&private, working);
            Ok(format!("  signature: {}", encoding::hex_encode(sig.as_bytes())))
        }
        "verify" => {
            print!("  public (hex): ");
            io::stdout().flush()?;
            let mut pk = String::new();
            stdin.lock().read_line(&mut pk)?;
            print!("  signature (hex): ");
            io::stdout().flush()?;
            let mut sig_hex = String::new();
            stdin.lock().read_line(&mut sig_hex)?;
            let public = Ed25519PublicKey::from_hex(pk.trim())?;
            let signature = Ed25519Signature::from_hex(sig_hex.trim())?;
            sign::ed25519_verify(&public, working, &signature)?;
            Ok("  valid: yes".to_owned())
        }
        _ => Err(CryptopalError::InvalidFormat {
            message: "action must be gen, sign, or verify".to_owned(),
        }),
    }
}

fn run_ecdsa(working: &[u8], stdin: &io::Stdin) -> Result<String, CryptopalError> {
    print!("  action (gen / sign / verify): ");
    io::stdout().flush()?;
    let mut action = String::new();
    stdin.lock().read_line(&mut action)?;
    match action.trim() {
        "gen" => {
            let kp = sign::ecdsa_p256_generate()?;
            Ok(format!(
                "  private: {}\n  public: {}",
                encoding::hex_encode(kp.private.0.as_slice()),
                encoding::hex_encode(&kp.public.0)
            ))
        }
        "sign" => {
            print!("  private (hex): ");
            io::stdout().flush()?;
            let mut sk = String::new();
            stdin.lock().read_line(&mut sk)?;
            let private = EcdsaP256PrivateKey::from_hex(sk.trim())?;
            let sig = sign::ecdsa_p256_sign(&private, working)?;
            Ok(format!("  signature: {}", encoding::hex_encode(&sig.0)))
        }
        "verify" => {
            print!("  public (hex): ");
            io::stdout().flush()?;
            let mut pk = String::new();
            stdin.lock().read_line(&mut pk)?;
            print!("  signature (hex): ");
            io::stdout().flush()?;
            let mut sig_hex = String::new();
            stdin.lock().read_line(&mut sig_hex)?;
            let public = EcdsaP256PublicKey::from_hex(pk.trim())?;
            let signature = EcdsaP256Signature::from_hex(sig_hex.trim())?;
            sign::ecdsa_p256_verify(&public, working, &signature)?;
            Ok("  valid: yes".to_owned())
        }
        _ => Err(CryptopalError::InvalidFormat {
            message: "action must be gen, sign, or verify".to_owned(),
        }),
    }
}

fn run_rsa_oaep(working: &[u8], stdin: &io::Stdin) -> Result<Vec<u8>, CryptopalError> {
    print!("  direction (enc / dec): ");
    io::stdout().flush()?;
    let mut dir = String::new();
    stdin.lock().read_line(&mut dir)?;
    let encrypt = dir.trim() == "enc";
    print!("  n (hex): ");
    io::stdout().flush()?;
    let mut n_hex = String::new();
    stdin.lock().read_line(&mut n_hex)?;
    print!("  e (hex, enc) or d (hex, dec): ");
    io::stdout().flush()?;
    let mut exp_hex = String::new();
    stdin.lock().read_line(&mut exp_hex)?;
    let n = parse_hex(n_hex.trim())?;
    let exp = parse_hex(exp_hex.trim())?;
    if encrypt {
        let public = asymmetric::RsaPublicKey { n, e: exp };
        Ok(asymmetric::rsa_oaep_encrypt(&public, working)?.into_vec())
    } else {
        let private = asymmetric::RsaPrivateKey {
            n,
            d: exp,
            e: parse_hex("10001")?,
        };
        Ok(asymmetric::rsa_oaep_decrypt(&private, working)?.into_vec())
    }
}

fn run_rsa_pss(working: &[u8], stdin: &io::Stdin) -> Result<String, CryptopalError> {
    print!("  action (sign / verify): ");
    io::stdout().flush()?;
    let mut action = String::new();
    stdin.lock().read_line(&mut action)?;
    print!("  n (hex): ");
    io::stdout().flush()?;
    let mut n_hex = String::new();
    stdin.lock().read_line(&mut n_hex)?;
    let n = parse_hex(n_hex.trim())?;
    match action.trim() {
        "sign" => {
            print!("  d (hex): ");
            io::stdout().flush()?;
            let mut d_hex = String::new();
            stdin.lock().read_line(&mut d_hex)?;
            let private = asymmetric::RsaPrivateKey {
                n,
                d: parse_hex(d_hex.trim())?,
                e: parse_hex("10001")?,
            };
            let sig = asymmetric::rsa_pss_sign(&private, working)?;
            Ok(format!("  signature: {}", encoding::hex_encode(sig.as_bytes())))
        }
        "verify" => {
            print!("  e (hex): ");
            io::stdout().flush()?;
            let mut e_hex = String::new();
            stdin.lock().read_line(&mut e_hex)?;
            print!("  signature (hex): ");
            io::stdout().flush()?;
            let mut sig_hex = String::new();
            stdin.lock().read_line(&mut sig_hex)?;
            let public = asymmetric::RsaPublicKey {
                n,
                e: parse_hex(e_hex.trim())?,
            };
            let sig = encoding::hex_decode(sig_hex.trim().trim_start_matches("0x").as_bytes())?;
            asymmetric::rsa_pss_verify(&public, working, &sig)?;
            Ok("  valid: yes".to_owned())
        }
        _ => Err(CryptopalError::InvalidFormat {
            message: "action must be sign or verify".to_owned(),
        }),
    }
}

fn run_rsa_gen(stdin: &io::Stdin) -> Result<String, CryptopalError> {
    print!("  bits (default 2048): ");
    io::stdout().flush()?;
    let mut bits = String::new();
    stdin.lock().read_line(&mut bits)?;
    let bits: u32 = if bits.trim().is_empty() {
        2048
    } else {
        bits.trim().parse().map_err(|_| CryptopalError::InvalidFormat {
            message: "bits must be a positive integer".to_owned(),
        })?
    };
    let generated = asymmetric::rsa_generate(bits, 65537)?;
    Ok(format!(
        "  n: {}\n  e: {}\n  d: {}\n  p: {}\n  q: {}",
        to_hex(&generated.pair.public.n),
        to_hex(&generated.pair.public.e),
        to_hex(&generated.pair.private.d),
        to_hex(&generated.p),
        to_hex(&generated.q)
    ))
}

fn run_pem(working: &[u8], stdin: &io::Stdin) -> Result<String, CryptopalError> {
    print!("  action (enc / dec): ");
    io::stdout().flush()?;
    let mut action = String::new();
    stdin.lock().read_line(&mut action)?;
    if action.trim() == "enc" {
        print!("  label (e.g. RSA PUBLIC KEY): ");
        io::stdout().flush()?;
        let mut label = String::new();
        stdin.lock().read_line(&mut label)?;
        Ok(pem::pem_encode(label.trim(), working))
    } else {
        let text = std::str::from_utf8(working).map_err(|_| CryptopalError::InvalidFormat {
            message: "PEM input must be utf-8 text".to_owned(),
        })?;
        let (label, der) = pem::pem_decode(text)?;
        Ok(format!(
            "  label: {label}\n  der: {}",
            encoding::hex_encode(&der)
        ))
    }
}

fn run_pkcs8(working: &[u8], stdin: &io::Stdin) -> Result<String, CryptopalError> {
    print!("  action (wrap / unwrap): ");
    io::stdout().flush()?;
    let mut action = String::new();
    stdin.lock().read_line(&mut action)?;
    match action.trim() {
        "wrap" => {
            print!("  key type (rsa / ed25519 / x25519): ");
            io::stdout().flush()?;
            let mut key_type = String::new();
            stdin.lock().read_line(&mut key_type)?;
            match key_type.trim() {
                "rsa" => {
                    print!("  n (hex): ");
                    io::stdout().flush()?;
                    let mut n_hex = String::new();
                    stdin.lock().read_line(&mut n_hex)?;
                    print!("  e (hex): ");
                    io::stdout().flush()?;
                    let mut e_hex = String::new();
                    stdin.lock().read_line(&mut e_hex)?;
                    print!("  d (hex): ");
                    io::stdout().flush()?;
                    let mut d_hex = String::new();
                    stdin.lock().read_line(&mut d_hex)?;
                    print!("  p (hex): ");
                    io::stdout().flush()?;
                    let mut p_hex = String::new();
                    stdin.lock().read_line(&mut p_hex)?;
                    print!("  q (hex): ");
                    io::stdout().flush()?;
                    let mut q_hex = String::new();
                    stdin.lock().read_line(&mut q_hex)?;
                    let key = asymmetric::RsaPrivateKey {
                        n: parse_hex(n_hex.trim())?,
                        e: parse_hex(e_hex.trim())?,
                        d: parse_hex(d_hex.trim())?,
                    };
                    let p = parse_hex(p_hex.trim())?;
                    let q = parse_hex(q_hex.trim())?;
                    let pkcs8 = der::rsa_private_key_to_pkcs8_der(&key, &p, &q)?;
                    Ok(format!("  pkcs8 der: {}", encoding::hex_encode(&pkcs8)))
                }
                "ed25519" => {
                    print!("  seed (hex, 32 bytes): ");
                    io::stdout().flush()?;
                    let mut seed_hex = String::new();
                    stdin.lock().read_line(&mut seed_hex)?;
                    let seed = sign::Ed25519PrivateKey::from_hex(seed_hex.trim())?;
                    let pkcs8 = der::ed25519_private_key_to_pkcs8_der(&seed);
                    Ok(format!("  pkcs8 der: {}", encoding::hex_encode(&pkcs8)))
                }
                "x25519" => {
                    print!("  private key (hex, 32 bytes): ");
                    io::stdout().flush()?;
                    let mut key_hex = String::new();
                    stdin.lock().read_line(&mut key_hex)?;
                    let private = X25519PrivateKey::from_hex(key_hex.trim())?;
                    let pkcs8 = der::x25519_private_key_to_pkcs8_der(&private);
                    Ok(format!("  pkcs8 der: {}", encoding::hex_encode(&pkcs8)))
                }
                _ => Err(CryptopalError::InvalidFormat {
                    message: "key type must be rsa, ed25519, or x25519".to_owned(),
                }),
            }
        }
        "unwrap" => {
            let material = if working.is_empty() {
                print!("  pkcs8 der (hex): ");
                io::stdout().flush()?;
                let mut der_hex = String::new();
                stdin.lock().read_line(&mut der_hex)?;
                encoding::hex_decode(der_hex.trim().trim_start_matches("0x").as_bytes())?
            } else {
                working.to_vec()
            };
            match der::private_key_from_pkcs8_der(&material)? {
                der::Pkcs8PrivateKey::Rsa(parsed) => Ok(format!(
                    "  type: rsa\n  n: {}\n  e: {}\n  d: {}\n  p: {}\n  q: {}",
                    to_hex(&parsed.key.n),
                    to_hex(&parsed.key.e),
                    to_hex(&parsed.key.d),
                    to_hex(&parsed.p),
                    to_hex(&parsed.q)
                )),
                der::Pkcs8PrivateKey::Ed25519(key) => Ok(format!(
                    "  type: ed25519\n  seed: {}",
                    encoding::hex_encode(key.as_bytes())
                )),
                der::Pkcs8PrivateKey::X25519(key) => Ok(format!(
                    "  type: x25519\n  private: {}",
                    encoding::hex_encode(key.as_bytes())
                )),
            }
        }
        _ => Err(CryptopalError::InvalidFormat {
            message: "action must be wrap or unwrap".to_owned(),
        }),
    }
}

fn run_spki(working: &[u8], stdin: &io::Stdin) -> Result<String, CryptopalError> {
    print!("  action (wrap / unwrap): ");
    io::stdout().flush()?;
    let mut action = String::new();
    stdin.lock().read_line(&mut action)?;
    match action.trim() {
        "wrap" => {
            print!("  key type (rsa / ed25519 / x25519 / ecdh-p256): ");
            io::stdout().flush()?;
            let mut key_type = String::new();
            stdin.lock().read_line(&mut key_type)?;
            match key_type.trim() {
                "rsa" => {
                    print!("  n (hex): ");
                    io::stdout().flush()?;
                    let mut n_hex = String::new();
                    stdin.lock().read_line(&mut n_hex)?;
                    print!("  e (hex): ");
                    io::stdout().flush()?;
                    let mut e_hex = String::new();
                    stdin.lock().read_line(&mut e_hex)?;
                    let key = asymmetric::RsaPublicKey {
                        n: parse_hex(n_hex.trim())?,
                        e: parse_hex(e_hex.trim())?,
                    };
                    let spki = der::rsa_public_key_to_spki_der(&key)?;
                    Ok(format!("  spki der: {}", encoding::hex_encode(&spki)))
                }
                "ed25519" => {
                    print!("  public key (hex, 32 bytes): ");
                    io::stdout().flush()?;
                    let mut pub_hex = String::new();
                    stdin.lock().read_line(&mut pub_hex)?;
                    let public = sign::Ed25519PublicKey::from_hex(pub_hex.trim())?;
                    let spki = der::ed25519_public_key_to_spki_der(&public);
                    Ok(format!("  spki der: {}", encoding::hex_encode(&spki)))
                }
                "x25519" => {
                    print!("  public key (hex, 32 bytes): ");
                    io::stdout().flush()?;
                    let mut pub_hex = String::new();
                    stdin.lock().read_line(&mut pub_hex)?;
                    let public = X25519PublicKey::from_hex(pub_hex.trim())?;
                    let spki = der::x25519_public_key_to_spki_der(&public);
                    Ok(format!("  spki der: {}", encoding::hex_encode(&spki)))
                }
                "ecdh-p256" => {
                    print!("  public key (hex, SEC1): ");
                    io::stdout().flush()?;
                    let mut pub_hex = String::new();
                    stdin.lock().read_line(&mut pub_hex)?;
                    let public = EcdhP256PublicKey::from_hex(pub_hex.trim())?;
                    let spki = der::ecdh_p256_public_key_to_spki_der(&public);
                    Ok(format!("  spki der: {}", encoding::hex_encode(&spki)))
                }
                _ => Err(CryptopalError::InvalidFormat {
                    message: "key type must be rsa, ed25519, x25519, or ecdh-p256".to_owned(),
                }),
            }
        }
        "unwrap" => {
            let material = if working.is_empty() {
                print!("  spki der (hex): ");
                io::stdout().flush()?;
                let mut der_hex = String::new();
                stdin.lock().read_line(&mut der_hex)?;
                encoding::hex_decode(der_hex.trim().trim_start_matches("0x").as_bytes())?
            } else {
                working.to_vec()
            };
            match der::public_key_from_spki_der(&material)? {
                der::SpkiPublicKey::Rsa(key) => Ok(format!(
                    "  type: rsa\n  n: {}\n  e: {}",
                    to_hex(&key.n),
                    to_hex(&key.e)
                )),
                der::SpkiPublicKey::Ed25519(key) => Ok(format!(
                    "  type: ed25519\n  public: {}",
                    encoding::hex_encode(key.as_bytes())
                )),
                der::SpkiPublicKey::X25519(key) => Ok(format!(
                    "  type: x25519\n  public: {}",
                    encoding::hex_encode(key.as_bytes())
                )),
                der::SpkiPublicKey::EcP256(key) => Ok(format!(
                    "  type: ecdh-p256\n  public: {}",
                    encoding::hex_encode(key.as_bytes())
                )),
            }
        }
        _ => Err(CryptopalError::InvalidFormat {
            message: "action must be wrap or unwrap".to_owned(),
        }),
    }
}

fn run_scrypt(working: &[u8], stdin: &io::Stdin) -> Result<Vec<u8>, CryptopalError> {
    print!("  salt (hex): ");
    io::stdout().flush()?;
    let mut salt_hex = String::new();
    stdin.lock().read_line(&mut salt_hex)?;
    let salt = encoding::hex_decode(salt_hex.trim().trim_start_matches("0x").as_bytes())?;
    print!("  log_n (default 15): ");
    io::stdout().flush()?;
    let mut log_n = String::new();
    stdin.lock().read_line(&mut log_n)?;
    let cost = ScryptCost {
        log_n: if log_n.trim().is_empty() {
            15
        } else {
            log_n.trim().parse().map_err(|_| CryptopalError::InvalidFormat {
                message: "log_n must be u8".to_owned(),
            })?
        },
        r: 8,
        p: 1,
    };
    Ok(kdf::scrypt_derive(working, &salt, cost, 32)?.into_vec())
}

fn run_argon2(working: &[u8], stdin: &io::Stdin) -> Result<Vec<u8>, CryptopalError> {
    print!("  salt (hex, >= 8 bytes): ");
    io::stdout().flush()?;
    let mut salt_hex = String::new();
    stdin.lock().read_line(&mut salt_hex)?;
    let salt = encoding::hex_decode(salt_hex.trim().trim_start_matches("0x").as_bytes())?;
    Ok(kdf::argon2id_derive(working, &salt, Argon2Params::default(), 32)?.into_vec())
}

fn preview_ascii(data: &[u8], max: usize) -> String {
    data.iter()
        .map(|&b| {
            if b.is_ascii_graphic() || b == b' ' {
                b as char
            } else {
                '.'
            }
        })
        .take(max)
        .collect()
}

fn run_rxor(ciphertext: &[u8]) -> Result<cryptopal_core::classic::RepeatingKeyResult, CryptopalError> {
    const KEY_RANGE: std::ops::RangeInclusive<usize> = 2..=40;

    let ranked = classic::score_key_sizes(ciphertext, &KEY_RANGE);
    if ranked.is_empty() {
        return Err(CryptopalError::InsufficientData {
            needed: 4,
            actual: ciphertext.len(),
        });
    }

    println!("  top key sizes by normalized edit distance:");
    for score in ranked.iter().take(5) {
        println!(
            "    size {:>2}  distance {:.4}",
            score.key_size, score.normalized_distance
        );
    }

    classic::crack_repeating_key_xor(ciphertext, &KEY_RANGE)
}

fn run_aes_command(working: &[u8], stdin: &io::Stdin) -> Result<Vec<u8>, CryptopalError> {
    print!("  direction (enc / dec): ");
    io::stdout().flush()?;
    let mut dir = String::new();
    stdin.lock().read_line(&mut dir)?;
    let direction = match dir.trim() {
        "enc" => CipherDirection::Encrypt,
        "dec" => CipherDirection::Decrypt,
        _ => {
            return Err(CryptopalError::InvalidFormat {
                message: "direction must be enc or dec".to_owned(),
            });
        }
    };

    print!("  mode (ecb / cbc / ctr): ");
    io::stdout().flush()?;
    let mut mode = String::new();
    stdin.lock().read_line(&mut mode)?;
    let block_mode = parse_block_mode(mode.trim())?;

    print!("  key size (128 / 256): ");
    io::stdout().flush()?;
    let mut bits = String::new();
    stdin.lock().read_line(&mut bits)?;
    let key_alg = match bits.trim() {
        "128" => KeyAlgorithm::Aes128,
        "256" => KeyAlgorithm::Aes256,
        _ => {
            return Err(CryptopalError::InvalidFormat {
                message: "key size must be 128 or 256".to_owned(),
            });
        }
    };

    print!("  key (hex): ");
    io::stdout().flush()?;
    let mut key_hex = String::new();
    stdin.lock().read_line(&mut key_hex)?;
    let key_bytes = encoding::hex_decode(key_hex.trim().trim_start_matches("0x").as_bytes())?;
    let key = Key::new(key_alg, &key_bytes)?;

    let iv = if block_mode == BlockMode::Ecb {
        None
    } else {
        print!("  iv (hex, 16 bytes): ");
        io::stdout().flush()?;
        let mut iv_hex = String::new();
        stdin.lock().read_line(&mut iv_hex)?;
        let iv_bytes = encoding::hex_decode(iv_hex.trim().trim_start_matches("0x").as_bytes())?;
        Some(Iv::from_slice(&iv_bytes)?)
    };

    print!("  input format (hex / b64 / raw): ");
    io::stdout().flush()?;
    let mut in_fmt = String::new();
    stdin.lock().read_line(&mut in_fmt)?;
    let input = encoding::decode_format(working, in_fmt.trim())?;

    let padding = if block_mode == BlockMode::Ctr {
        PaddingMode::None
    } else {
        print!("  padding (none / pkcs7): ");
        io::stdout().flush()?;
        let mut pad = String::new();
        stdin.lock().read_line(&mut pad)?;
        parse_padding_mode(pad.trim())?
    };

    print!("  output (hex / b64 / ascii): ");
    io::stdout().flush()?;
    let mut out_fmt = String::new();
    stdin.lock().read_line(&mut out_fmt)?;
    let out_fmt = out_fmt.trim();

    let params = AesBlockParams {
        key,
        mode: block_mode,
        iv,
        padding,
    };
    let result = aes_block(direction, &params, input.as_bytes())?;
    println!("  {}", encoding::format_output(result.as_bytes(), out_fmt));
    Ok(result.into_vec())
}

fn parse_block_mode(s: &str) -> Result<BlockMode, CryptopalError> {
    match s {
        "ecb" => Ok(BlockMode::Ecb),
        "cbc" => Ok(BlockMode::Cbc),
        "ctr" => Ok(BlockMode::Ctr),
        _ => Err(CryptopalError::InvalidFormat {
            message: "mode must be ecb, cbc, or ctr".to_owned(),
        }),
    }
}

fn parse_padding_mode(s: &str) -> Result<PaddingMode, CryptopalError> {
    match s {
        "none" => Ok(PaddingMode::None),
        "pkcs7" => Ok(PaddingMode::Pkcs7),
        _ => Err(CryptopalError::InvalidFormat {
            message: "padding must be none or pkcs7".to_owned(),
        }),
    }
}

fn run_interactive_pipeline(
    data: &[u8],
    pipeline: &str,
    stdin: &io::Stdin,
) -> Result<Vec<u8>, CryptopalError> {
    let raw_steps: Vec<&str> = pipeline
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();

    let mut buf = data.to_vec();

    for step in &raw_steps {
        let is_encode = matches!(*step, ">hex" | ">b64" | ">ascii");

        if *step == "xor" {
            print!("  xor key (hex string, e.g. 2f or 686974): ");
            io::stdout().flush()?;
            let mut key_str = String::new();
            stdin.lock().read_line(&mut key_str)?;
            let key = encoding::hex_decode(key_str.trim().trim_start_matches("0x").as_bytes())
                .map_err(|_| CryptopalError::Pipeline {
                    step: "xor".to_owned(),
                    message: format!("invalid xor key: {}", key_str.trim()),
                })?;
            buf = classic::xor_apply(&buf, &key).into_vec();
            println!("{}", step_preview(step, &buf));
            continue;
        }

        let parsed = parse_pipeline(step)?;
        let step_ref = parsed.first().ok_or(CryptopalError::Pipeline {
            step: (*step).to_owned(),
            message: "empty step".to_owned(),
        })?;

        if let Some(line) = format_print_step(step_ref, &buf) {
            println!("  {line}");
        }

        buf = match step_ref {
            PipelineStep::Hex => encoding::hex_decode(&buf)?,
            PipelineStep::B64 => encoding::b64_decode(&buf)?,
            PipelineStep::Raw => buf,
            PipelineStep::XorHex(key_str) => {
                let key = encoding::hex_decode(key_str.trim().trim_start_matches("0x").as_bytes())
                    .map_err(|_| CryptopalError::Pipeline {
                        step: format!("xor:{key_str}"),
                        message: "invalid xor key".to_owned(),
                    })?;
                classic::xor_apply(&buf, &key).into_vec()
            }
            PipelineStep::XorString(key_str) => {
                classic::xor_apply(&buf, key_str.as_bytes()).into_vec()
            }
            PipelineStep::PrintHex | PipelineStep::PrintB64 | PipelineStep::PrintAscii => buf,
        };

        if !is_encode {
            println!("{}", step_preview(step, &buf));
        }
    }

    Ok(buf)
}

fn print_menu() {
    println!("[quick]");
    println!("  hex      hex dump (first 32 rows)");
    println!("  strings  extract printable strings");
    println!("  entropy  entropy score");
    println!("[enhanced]");
    println!("  freq     byte frequency top 16");
    println!("  blocks   high-entropy block map  (threshold 7.0, 256-byte chunks)");
    println!("  xor      single-byte xor key search  (first 4KB)");
    println!("  enc      detect base64, hex blobs, hashes, URLs, IPs");
    println!("  grep     regex search");
    println!("  brute    brute-force all 256 xor keys, top 5 by English score");
    println!("  xenc     xor-encode with a plain-string key (single / lines mode)");
    println!("  convert  pipeline: xor:2f,>b64  or  xors:ICE,>hex  (result saved to scratch)");
    println!("[classical]");
    println!("  hamming  bit distance vs a hex string");
    println!("  rxor     crack repeating-key XOR (Cryptopals #6)");
    println!("  ecb      detect duplicate blocks (ECB heuristic)");
    println!("[oracle labs]");
    println!("  lab-ecb  byte-at-a-time ECB attack on built-in lab oracle");
    println!("  lab-po   CBC padding oracle attack on built-in lab oracle");
    println!("[symmetric]");
    println!("  pad      PKCS#7 pad to 16-byte boundary (saved to scratch)");
    println!("  unpad    remove PKCS#7 padding (saved to scratch)");
    println!("  aes      AES-128/256 ECB/CBC/CTR enc or dec (saved to scratch)");
    println!("[asymmetric]");
    println!("  rsa-key  derive RSA key from p, q, e (prints n, e, d)");
    println!("  rsa-enc  raw RSA encrypt (saved to scratch)");
    println!("  rsa-dec  raw RSA decrypt (saved to scratch)");
    println!("  dh       compute DH shared secret from p, g, private, peer public");
    println!("  x25519   X25519 gen / shared secret");
    println!("  ecdh-p256  ECDH P-256 gen / shared secret");
    println!("[digest / mac / kdf]");
    println!("  hash     MD5 / SHA-1 / SHA-256 digest (saved to scratch)");
    println!("  hmac     HMAC-MD5 / SHA-1 / SHA-256 (saved to scratch)");
    println!("  pbkdf2   PBKDF2-HMAC-SHA256 key derivation (saved to scratch)");
    println!("  hkdf     HKDF-SHA256 extract+expand (saved to scratch)");
    println!("[aead]");
    println!("  aead     AES-GCM or ChaCha20-Poly1305 enc/dec (saved to scratch)");
    println!("           AES-GCM: optional fixed nonce + session nonce-reuse tracking");
    println!("[signatures]");
    println!("  ed25519  gen / sign / verify");
    println!("  ecdsa    P-256 gen / sign / verify");
    println!("[rsa padding / keygen]");
    println!("  rsa-oaep RSA-OAEP encrypt/decrypt (saved to scratch)");
    println!("  rsa-pss  RSA-PSS sign/verify");
    println!("  rsa-gen  generate RSA key pair");
    println!("[encoding]");
    println!("  pem      PEM wrap/unwrap DER");
    println!("  pkcs8    private key PKCS#8 wrap/unwrap (rsa / ed25519 / x25519)");
    println!("  spki     public key SPKI wrap/unwrap (rsa / ed25519 / x25519 / ecdh-p256)");
    println!("  scrypt   scrypt key derivation (saved to scratch)");
    println!("  argon2   Argon2id key derivation (saved to scratch)");
    println!("  clear    reset scratch — back to file data");
    println!("  q        quit");
}
