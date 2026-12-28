//! Runs TOTP.rs against the canonical vectors: the normative annex in the
//! libs/specification submodule. The counterpart to the C# and the TypeScript
//! harness, with one trial per vector.

use std::collections::HashMap;
use std::fmt::Debug;
use std::fs;
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use libtest_mimic::{Arguments, Failed, Trial};
use open_charging_cloud_totp::{
    format_totp_authorization, generate_totps_at, parse_totp_authorization, verify_totp_at,
    HashAlgorithm, TotpError, TotpOptions, Totps, TLS_EXPORTER_LABEL,
};
use serde::de::DeserializeOwned;
use serde::Deserialize;

/// The name this harness (and its implementation under test) is known by
/// within the vector files ("knownDeviations"/"notApplicable").
const IMPLEMENTATION_NAME: &str = "totp.rs";

/// The optional capabilities TOTP.rs provides.
const CAPABILITIES: [&str; 3] = [
    "tlsChannelBinding",
    "httpAuthentication",
    "httpVerification",
];

/// Every capability name that exists in the vector format at all. A vector
/// requiring anything outside this list means the vector file is newer than
/// this harness - fail, never skip silently.
const KNOWN_CAPABILITIES: [&str; 3] = [
    "tlsChannelBinding",
    "httpAuthentication",
    "httpVerification",
];

#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Input {
    shared_secret: String,
    unix_timestamp_millis: i64,
    validity_time_seconds: Option<f64>,
    totp_length: Option<f64>,
    alphabet: Option<String>,
    hash_algorithm: Option<String>,
    tls_exporter_material_hex: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Tokens {
    previous: String,
    current: String,
    next: String,
    remaining_time_seconds: u64,
    end_time_unix_seconds: u64,
}

#[derive(Deserialize)]
struct GenerationVector {
    id: String,
    input: Input,
    expected: Tokens,
    #[serde(default)]
    requires: Vec<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct InvalidInputVector {
    id: String,
    input: Input,
    expected_error: String,
    #[serde(default)]
    known_deviations: Vec<String>,
    #[serde(default)]
    not_applicable: Vec<String>,
}

#[derive(Deserialize)]
struct Credentials {
    login: String,
    totp: String,
}

#[derive(Deserialize)]
struct Header {
    header: String,
}

#[derive(Deserialize)]
struct RoundTripVector {
    id: String,
    input: Credentials,
    expected: Header,
}

#[derive(Deserialize)]
struct ParseVector {
    id: String,
    header: String,
    expected: Credentials,
}

#[derive(Deserialize)]
struct InvalidHeader {
    id: String,
    header: String,
}

#[derive(Deserialize)]
struct VectorFile<T> {
    #[serde(default)]
    requires: Vec<String>,
    vectors: Vec<T>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct HttpAuthFile {
    #[serde(default)]
    requires: Vec<String>,
    vectors: Vec<RoundTripVector>,
    parse_vectors: Vec<ParseVector>,
    invalid_headers: Vec<InvalidHeader>,
}

/// A login's TOTP configuration; the clock is the verifier's.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct LoginConfiguration {
    shared_secret: String,
    validity_time_seconds: Option<u64>,
    totp_length: Option<u32>,
    alphabet: Option<String>,
    hash_algorithm: Option<String>,
    #[serde(default)]
    tls_channel_binding: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Verifier {
    unix_timestamp_millis: i64,
    logins: HashMap<String, LoginConfiguration>,
}

/// "accepted" with the login, "rejected" or "malformed".
#[derive(Debug, Deserialize, PartialEq)]
struct Answer {
    outcome: String,
    login: Option<String>,
}

#[derive(Deserialize)]
struct VerificationVector {
    id: String,
    authorization: Option<String>,
    expected: Answer,
}

#[derive(Deserialize)]
struct VerificationFile {
    #[serde(default)]
    requires: Vec<String>,
    verifier: Verifier,
    vectors: Vec<VerificationVector>,
}

fn load<T: DeserializeOwned>(file_name: &str) -> T {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../libs/specification/TimeBasedOneTimePasswords/test-vectors")
        .join(file_name);
    let json = fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("{}: {e} - submodules checked out?", path.display()));
    serde_json::from_str(&json).unwrap_or_else(|e| panic!("{file_name}: {e}"))
}

fn check<T: PartialEq + Debug>(what: &str, actual: T, expected: T) -> Result<(), Failed> {
    if actual == expected {
        Ok(())
    } else {
        Err(format!("{what}: expected {expected:?}, but got {actual:?}").into())
    }
}

/// The capabilities in the list that TOTP.rs lacks.
fn missing(requires: &[String]) -> Vec<&str> {
    let lacks = |c: &&str| !CAPABILITIES.contains(c);
    requires.iter().map(String::as_str).filter(lacks).collect()
}

fn unknown(requires: &[String]) -> Vec<&str> {
    let unknown = |c: &&str| !KNOWN_CAPABILITIES.contains(c);
    requires
        .iter()
        .map(String::as_str)
        .filter(unknown)
        .collect()
}

fn skipped(name: String) -> Trial {
    Trial::test(name, || Ok(())).with_ignored_flag(true)
}

fn generate(input: &Input) -> Result<Result<Totps, TotpError>, Failed> {
    let material = match &input.tls_exporter_material_hex {
        Some(hex) => Some(
            (0..hex.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&hex[i..i + 2], 16))
                .collect::<Result<Vec<u8>, _>>()?,
        ),
        None => None,
    };
    let mut options = TotpOptions::new(&input.shared_secret);
    if let Some(material) = material.as_deref() {
        options = options.tls_exporter_material(material);
    }

    // What the typed API cannot represent fails here. It belongs under
    // "notApplicable" in the generator, and is no rejection by TOTP.rs.
    if let Some(seconds) = input.validity_time_seconds {
        options = options.validity_time(Duration::try_from_secs_f64(seconds)?);
    }
    if let Some(length) = input.totp_length {
        if length.fract() != 0.0 || !(0.0..=f64::from(u32::MAX)).contains(&length) {
            return Err(format!("the token length {length} is no u32").into());
        }
        options = options.totp_length(length as u32);
    }
    if let Some(alphabet) = &input.alphabet {
        options = options.alphabet(alphabet);
    }
    if let Some(name) = &input.hash_algorithm {
        match name.parse::<HashAlgorithm>() {
            Ok(hash_algorithm) => options = options.hash_algorithm(hash_algorithm),
            Err(error) => return Ok(Err(error)),
        }
    }

    Ok(generate_totps_at(&options, input.unix_timestamp_millis))
}

fn generation_vectors(trials: &mut Vec<Trial>) -> Vec<String> {
    let file: VectorFile<GenerationVector> = load("totp-test-vectors.json");
    let mut requires = file.requires;
    let count = file.vectors.len();

    trials.push(Trial::test("generation: are loaded", move || {
        check("at least 30", count >= 30, true)
    }));

    for vector in file.vectors {
        requires.extend(vector.requires.iter().cloned());

        let name = format!("generation: {}", vector.id);
        let missing = missing(&vector.requires);

        if !missing.is_empty() {
            trials.push(skipped(format!(
                "{name} (requires: {})",
                missing.join(", ")
            )));
            continue;
        }

        trials.push(Trial::test(name, move || {
            let totps = generate(&vector.input)??;
            let expected = vector.expected;
            check("previous", totps.previous, expected.previous)?;
            check("current", totps.current, expected.current)?;
            check("next", totps.next, expected.next)?;
            check(
                "remaining time",
                totps.remaining_time,
                Duration::from_secs(expected.remaining_time_seconds),
            )?;
            check("end time", totps.end_time, expected.end_time_unix_seconds)
        }));
    }

    requires
}

fn invalid_input_vectors(trials: &mut Vec<Trial>) -> Vec<String> {
    let file: VectorFile<InvalidInputVector> = load("totp-invalid-inputs.json");
    let names_us = |names: &[String]| names.iter().any(|name| name == IMPLEMENTATION_NAME);
    let count = file.vectors.len();

    trials.push(Trial::test("invalid input: are loaded", move || {
        check("at least 15", count >= 15, true)
    }));

    for vector in file.vectors {
        let name = format!("invalid input: {}", vector.id);

        trials.push(if names_us(&vector.not_applicable) {
            skipped(format!("{name} (not representable in this API)"))
        } else if names_us(&vector.known_deviations) {
            skipped(format!(
                "{name} (documented deviation, see docs/spec-deviations.md)"
            ))
        } else {
            Trial::test(name, move || match generate(&vector.input)? {
                Ok(_) => Err("tokens were generated".into()),
                Err(error) => check("error", error.to_string(), vector.expected_error),
            })
        });
    }

    file.requires
}

fn http_authentication_vectors(trials: &mut Vec<Trial>) -> Vec<String> {
    let file: HttpAuthFile = load("totp-http-auth-vectors.json");
    let missing = missing(&file.requires);

    if !missing.is_empty() {
        trials.push(skipped(format!(
            "http authentication (requires: {})",
            missing.join(", ")
        )));
        return file.requires;
    }

    let counts = (
        file.vectors.len(),
        file.parse_vectors.len(),
        file.invalid_headers.len(),
    );
    trials.push(Trial::test("http authentication: are loaded", move || {
        let enough = counts.0 >= 5 && counts.1 >= 10 && counts.2 >= 16;
        check("at least 5, 10 and 16", enough, true)
    }));

    let check_parse = |header: &str, expected: &Credentials| -> Result<(), Failed> {
        let parsed = parse_totp_authorization(header)?;
        check("login", &parsed.login, &expected.login)?;
        check("totp", &parsed.totp, &expected.totp)
    };

    for vector in file.vectors {
        let name = format!("http authentication: round-trip: {}", vector.id);
        trials.push(Trial::test(name, move || {
            let header = format_totp_authorization(&vector.input.login, &vector.input.totp)?;
            check("header", &header, &vector.expected.header)?;
            check_parse(&header, &vector.input)
        }));
    }

    for vector in file.parse_vectors {
        let name = format!("http authentication: parse: {}", vector.id);
        trials.push(Trial::test(name, move || {
            check_parse(&vector.header, &vector.expected)
        }));
    }

    for vector in file.invalid_headers {
        let name = format!("http authentication: reject: {}", vector.id);
        trials.push(Trial::test(name, move || {
            check(
                "accepted",
                parse_totp_authorization(&vector.header).is_ok(),
                false,
            )
        }));
    }

    file.requires
}

/// What a server makes of TOTP.rs: it parses the header, looks up the login and
/// has `verify_totp_at` decide. The mapping and the answers are the server's
/// part and stand here, the parsing and the verification are the library's.
fn answer(verifier: &Verifier, authorization: Option<&str>) -> Result<Answer, Failed> {
    let answer = |outcome: &str, login| Answer {
        outcome: outcome.to_owned(),
        login,
    };

    let Some(authorization) = authorization else {
        return Ok(answer("rejected", None));
    };
    let Ok(credentials) = parse_totp_authorization(authorization) else {
        return Ok(answer("malformed", None));
    };
    let Some(configuration) = verifier.logins.get(&credentials.login) else {
        return Ok(answer("rejected", None));
    };

    // There is no TLS here and so no exporter material: a login configured for
    // channel binding must be let in with no token at all.
    let mut options = TotpOptions::new(&configuration.shared_secret)
        .tls_channel_binding(configuration.tls_channel_binding);
    if let Some(seconds) = configuration.validity_time_seconds {
        options = options.validity_time(Duration::from_secs(seconds));
    }
    if let Some(length) = configuration.totp_length {
        options = options.totp_length(length);
    }
    if let Some(alphabet) = &configuration.alphabet {
        options = options.alphabet(alphabet);
    }
    if let Some(name) = &configuration.hash_algorithm {
        options = options.hash_algorithm(name.parse()?);
    }

    let verified = verify_totp_at(&credentials.totp, &options, verifier.unix_timestamp_millis)?;

    Ok(if verified {
        answer("accepted", Some(credentials.login))
    } else {
        answer("rejected", None)
    })
}

fn http_verification_vectors(trials: &mut Vec<Trial>) -> Vec<String> {
    let file: VerificationFile = load("totp-http-verification-vectors.json");
    let missing = missing(&file.requires).join(", ");
    let verifier = Arc::new(file.verifier);
    let count = file.vectors.len();

    trials.push(Trial::test("http verification: are loaded", move || {
        check("at least 20", count >= 20, true)
    }));

    for vector in file.vectors {
        let name = format!("http verification: {}", vector.id);

        if !missing.is_empty() {
            trials.push(skipped(format!("{name} (requires: {missing})")));
            continue;
        }

        let verifier = Arc::clone(&verifier);
        trials.push(Trial::test(name, move || {
            let actual = answer(&verifier, vector.authorization.as_deref())?;
            check("answer", actual, vector.expected)
        }));
    }

    file.requires
}

/// Structural properties that hold for ALL inputs, beyond the pinned example
/// values of the vector files. The other harnesses assert the same ones.
fn format_properties(trials: &mut Vec<Trial>) {
    const SHARED_SECRET: &str = "secure!Charging!";
    const TIMESTAMP: i64 = 1_716_423_785_000;

    fn token(shared_secret: &str) -> Result<String, TotpError> {
        generate_totps_at(&TotpOptions::new(shared_secret), TIMESTAMP).map(|totps| totps.current)
    }

    trials.push(Trial::test("format: defaults to HMAC-SHA256", || {
        let sha256 = TotpOptions::new(SHARED_SECRET).hash_algorithm(HashAlgorithm::Sha256);
        let sha256 = generate_totps_at(&sha256, TIMESTAMP)?.current;
        check("current", token(SHARED_SECRET)?, sha256)
    }));

    trials.push(Trial::test(
        "format: overlaps previous/current/next across adjacent slots",
        || {
            let options = TotpOptions::new(SHARED_SECRET);
            let next = generate_totps_at(&options, TIMESTAMP)?.next;
            let current = generate_totps_at(&options, TIMESTAMP + 30_000)?.current;
            let previous = generate_totps_at(&options, TIMESTAMP + 60_000)?.previous;
            check("current", &current, &next)?;
            check("previous", &previous, &next)
        },
    ));

    trials.push(Trial::test(
        "format: reads the hash as a ring buffer: position i + hashLength repeats position i",
        || {
            let options = TotpOptions::new(SHARED_SECRET).totp_length(96);
            let totp = generate_totps_at(&options, TIMESTAMP)?.current;
            check("repetition", &totp, &totp[..32].repeat(3))
        },
    ));

    trials.push(Trial::test(
        "format: empty TLS exporter material equals no material",
        || {
            let raw = generate_totps_at(&TotpOptions::new(SHARED_SECRET), TIMESTAMP)?;
            let empty = generate_totps_at(
                &TotpOptions::new(SHARED_SECRET).tls_exporter_material(&[]),
                TIMESTAMP,
            )?;
            check("tokens", empty, raw)
        },
    ));

    trials.push(Trial::test(
        "format: channel binding changes every token",
        || {
            let material: Vec<u8> = (0..32).collect();
            let raw = generate_totps_at(&TotpOptions::new(SHARED_SECRET), TIMESTAMP)?;
            let bound = generate_totps_at(
                &TotpOptions::new(SHARED_SECRET).tls_exporter_material(&material),
                TIMESTAMP,
            )?;
            check("previous changed", bound.previous != raw.previous, true)?;
            check("current changed", bound.current != raw.current, true)?;
            check("next changed", bound.next != raw.next, true)
        },
    ));

    trials.push(Trial::test(
        "format: TLS exporter label is frozen",
        || {
            check(
                "label",
                TLS_EXPORTER_LABEL,
                "EXPORTER-Time-Based-One-Time-Password-v1",
            )
        },
    ));

    // The vectors name the whitespace characters of spec section 3 and a few
    // that are none. This asks about every character of the Basic Multilingual
    // Plane that is neither a letter nor a digit.
    trials.push(Trial::test(
        "format: takes for whitespace what the specification lists, and nothing else",
        || {
            const WHITESPACE: &str = "\t\n\u{B}\u{C}\r \u{A0}\u{1680}\u{2000}\u{2001}\u{2002}\u{2003}\u{2004}\u{2005}\u{2006}\u{2007}\u{2008}\u{2009}\u{200A}\u{2028}\u{2029}\u{202F}\u{205F}\u{3000}";
            const REJECTED: &str = "\u{85}\u{FEFF}";

            let plain = token(SHARED_SECRET);
            let error = Err(TotpError::WhitespaceInSharedSecret);

            for c in ('\0'..='\u{FFFF}').filter(|c| !c.is_alphanumeric()) {
                let actual = [
                    token(&format!("{c}{SHARED_SECRET}")),
                    token(&format!("{SHARED_SECRET}{c}")),
                    token(&format!("secure!{c}Charging!")),
                ];
                let name = format!("{c:?}");

                if WHITESPACE.contains(c) {
                    check(&name, actual, [plain.clone(), plain.clone(), error.clone()])?;
                } else if REJECTED.contains(c) {
                    check(&name, actual, [error.clone(), error.clone(), error.clone()])?;
                } else {
                    check(&name, actual.iter().all(Result::is_ok), true)?;
                    // Not the second one: HMAC pads a key with zeros, so a NUL
                    // behind the shared secret changes nothing.
                    check(&name, actual[0] != plain && actual[2] != plain, true)?;
                }
            }

            Ok(())
        },
    ));
}

fn main() -> ExitCode {
    let mut trials = Vec::new();
    let mut requires = generation_vectors(&mut trials);
    requires.extend(invalid_input_vectors(&mut trials));
    requires.extend(http_authentication_vectors(&mut trials));
    requires.extend(http_verification_vectors(&mut trials));
    format_properties(&mut trials);

    trials.push(Trial::test(
        "vector files require only capabilities this harness knows about",
        move || check("unknown", unknown(&requires), Vec::new()),
    ));

    libtest_mimic::run(&Arguments::from_args(), trials).exit_code()
}
