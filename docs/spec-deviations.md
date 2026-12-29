# Known deviations from the specification

The [token format specification](../libs/specification/TimeBasedOneTimePasswords/totp-token-format.md)
requires input validation (section 5) beyond what the implementations
historically performed. Deviations are

 * marked on their vector in `totp-invalid-inputs.json` of the
   specification's annex
   (`"knownDeviations": ["<implementation>"]`), so the conformance harness
   skips them instead of failing, and
 * **pinned** by a characterization test in
   `Tests/TOTPConformance_Tests/KnownDeviationTests.cs`, so a fix cannot go
   unnoticed: when the implementation changes, the characterization test
   fails — then remove the marker in the annex generator
   (`libs/specification/TimeBasedOneTimePasswords/tools/generate-test-vectors.py`),
   regenerate (commit Whitepapers first, then the implementation repos, then
   the pins here), and delete the characterization test.

TOTP.ts, TOTP.rs, [TOTP.py](https://github.com/Vanaheimr/TOTP.PY) and
[TOTP.go](https://github.com/Vanaheimr/TOTP.GO)
have no deviations: they implement every validation rule of specification
section 5.


## TOTP.NET / Hermod

### timestamp-year-9999 (last slot of the calendar)

Found by the `timestamp-year-9999` vector, which therefore uses
9999-12-31T23:59:**28**Z: the very last slot of the calendar ends at
10000-01-01T00:00:00Z (`endTime = (S + 1) · V`, spec section 4.1), which
.NET's `DateTimeOffset` `EndTime` cannot represent, so `GenerateTOTPs` throws an
`ArgumentOutOfRangeException` instead of returning the — perfectly derivable
— tokens. TOTP.ts, TOTP.rs and TOTP.py represent `endTime` as Unix seconds and compute the same slot fine.

Purely theoretical, recorded for completeness. Pinned by
`KnownDeviationTests.LastSlotOfTheCalendar_EndTimeOverflows`.


## Fixed deviations

The following input validation gaps in Hermod were found by this suite and
**fixed in Hermod on 2026-08-22** (`Hermod/TOTP/TOTP.cs`, both `Initial
Checks` regions, in the same check order as TOTP.ts). Their vectors run as
regular `InvalidInputVectorTests` on both implementations now:

 * **validity-zero** — used to reach `currentUnixTime % 0` and throw a
   `DivideByZeroException`; now rejected with the shared message
   `The validity time must be a positive integer number of seconds!`.
 * **validity-negative** — used to be silently accepted (the slot quotient
   saturated to 0, the remaining time went negative); now rejected.
 * **validity-fractional** — used to be silently accepted (the `TimeSpan`
   parameter made e.g. 4.5 s representable, with slot arithmetic outside the
   specified format); now rejected: the validity must be a whole, positive
   number of seconds (`Ticks % TimeSpan.TicksPerSecond == 0`).
 * **timestamp-negative** — pre-epoch timestamps used to saturate to slot 0
   silently; now rejected with the shared message
   `The timestamp must be a non-negative Unix timestamp in milliseconds!`.

Found by differential fuzzing of Hermod, TOTP.ts and the vector generator on
2026-12-27 and fixed in all three on 2026-12-28. The specification had not
said what it means by whitespace, so each of them followed its language:

 * **U+FEFF (byte order mark)** around the shared secret or the alphabet was
   trimmed by TOTP.ts and became part of the HMAC key in Hermod;
 * **U+0085 (next line)** the other way round - and `TOTPConfig.TryParse`
   had trimmed it before the generator could see it;
 * **U+001C to U+001F** were trimmed by the generator (Python) alone.

The same shared secret therefore yielded different tokens. The specification
lists its whitespace characters now (section 3) and has U+FEFF and U+0085
rejected wherever they stand (`secret-*-byte-order-mark`,
`secret-*-next-line`, `alphabet-leading-byte-order-mark`,
`alphabet-trailing-next-line`).

 * **An alphabet outside the Basic Multilingual Plane**, forbidden by
   section 3 but missing from the table of section 5, was accepted by Hermod,
   whose tokens then contained halves of surrogate pairs, and rejected by
   TOTP.ts for "duplicate characters". Both reject it with a message of its
   own now (`alphabet-outside-bmp*`).
 * **The login of `Authorization: TOTP`** had the same gap, found when
   TOTP.rs was compared to TOTP.ts on random headers: a U+FEFF around it was
   trimmed by TOTP.ts and part of the login elsewhere, a U+0085 trimmed by
   Hermod alone - by its WebSocket and proxy clients even before they built
   the header. The HTTP specification had not said that a login is trimmed at
   all; its section 5.1 does now, with the whitespace of the token format,
   and has both characters rejected (`login-*-byte-order-mark`,
   `login-*-next-line`). Fixed in all three on 2026-12-28.
 * **Lenient decoding of `Authorization: TOTP`** in Hermod, found by the same
   comparison of headers and fixed on 2026-12-28: it replaced bytes that are
   not UTF-8, dropped an incomplete character at the end, completed half a
   padding and trimmed the Base64. A valid token with a byte 0xC3 behind it was let in by
   the WebSocket server (`malformed-totp-truncated-utf8`). No way around the
   token, which had to be known, but not the exact comparison section 5.3
   asks for. TOTP.ts and TOTP.rs rejected all of these already.
 * **Unused bits of the Base64** in `Authorization: TOTP` were the other way
   round: Hermod (its .NET decoder) rejected a last character with bits set
   that encode nothing, TOTP.ts and TOTP.rs ignored them. RFC 4648 section 3.5
   allows both and the specification had not decided; section 5.1 demands zero
   now (`*-base64-unused-bits*`). Fixed in TOTP.ts and TOTP.rs on 2026-12-28.


## Differences that are NOT deviations

 * **Optional capabilities** — TLS v1.3 channel binding (spec section 6) and
   the `Authorization: TOTP` scheme of the HTTP authentication binding with
   its server-side verification — are implemented by Hermod, TOTP.ts, TOTP.rs
   and [TOTP.py](https://github.com/Vanaheimr/TOTP.PY), so all harnesses
   run all their vectors. Hermod is a server and answers the verification
   vectors as one. TOTP.ts, TOTP.rs and TOTP.py are libraries: they parse the
   header and verify the token (`verifyTOTP()`, `verify_totp_at()`), and the
   login lookup is up to their caller, here the harness. A login configured
   for channel binding they refuse themselves on a connection without exporter
   material, when told `tlsChannelBinding` or `tls_channel_binding`.
 * **Malformed credentials answered with 401**: Hermod's WebSocket server
   does not tell a malformed `Authorization` header from a failed one —
   HTTP binding section 8 allows that (MAY), and the verification vectors'
   `malformed` accepts `400` or `401`.
 * **Logins configured for channel binding rejected over HTTP/1.1 and
   HTTP/2**: there Hermod's WebSocket server has no TLS exporter material
   (`SslStream` exposes none), so it lets in no token of a login whose
   `TOTPConfig` asks for binding (`TLSChannelBinding`) — what HTTP binding
   sections 5.3 and 6.2 require of such a verifier. Over HTTP/3 it takes
   the material from its own QUIC and verifies bound tokens. The
   28 TCP verification cases cover this rejection. Six additional cases
   call both verifiers directly with exporter material. A withdrawn `tlscb=false` changing nothing. A limit of the TLS library,
   not a deviation from the text.
 * **No `tlscb` in `Authorization: TOTP`**: Hermod `2c8a5d72` (2026-11-19)
   took the binding flag out of the header — whether a token is bound is
   the login's configuration. The specification followed (2026-11-20),
   TOTP.ts 0.5.0 as well; both parsers ignore a `tlscb` like any unknown
   parameter. Not a deviation any more, recorded because the nightly of
   2026-11-20 went red on it before the specification moved.
 * **Lenient hash algorithm parsing**: Hermod's
   `TOTPHashAlgorithmExtensions.TryParse` also accepts `SHA-256`,
   `HMAC_SHA512` etc. Spec section 3 explicitly allows this (MAY).
 * **Rejection point for unknown hash algorithms**: Hermod rejects them at
   its parsing boundary (string → enum), as does TOTP.rs; TOTP.ts and TOTP.py
   inside the generator. Spec
   section 5 allows both.
 * **Fractional token length** (`length-fractional`) is unrepresentable in the
   typed APIs of Hermod (`UInt32`), TOTP.rs (`u32`) and TOTP.go (`int`), a **negative validity
   time** (`validity-negative`) in that of TOTP.rs (`Duration`) — rejections by
   construction, marked `notApplicable`, not deviations.
 * **`EndTime` return value**: TOTP.NET / Hermod additionally returns the window end
   `(S + 1) · V` as a `DateTimeOffset`, and TOTP.ts, TOTP.rs and TOTP.py as Unix seconds
   (`endTime` / `end_time`). Return shapes are
   API surface, not token format — the vectors' `endTimeUnixSeconds` holds all
   implementations to the same end.
 * **Remaining time as a duration**: Hermod measures it from the unfloored
   timestamp, exact to the tick (24.001 s at `…785.999`); TOTP.ts, TOTP.rs,
   TOTP.py and the vectors count whole seconds from the floored timestamp
   (25 s). Spec section 4.1 allows both: the exact duration's ceiling is always
   the whole-second value, and both name the same end.
