/*
 * Copyright (c) 2024-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of TOTPConformanceTests <https://github.com/Vanaheimr/TOTPConformanceTests>
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

import { describe, expect, it } from "vitest";

import { formatTOTPAuthorization,
         formatTOTPHeader,
         generateTOTPs,
         parseTOTPAuthorization,
         parseTOTPHeader,
         TLS_EXPORTER_LABEL,
         verifyTOTP,
         type GenerateTOTPOptions,
         type TOTPCredentials,
         type TOTPHashAlgorithm } from "../../../libs/TOTP.TS/src/index";

import {
    CAPABILITIES,
    KNOWN_CAPABILITIES,
    IMPLEMENTATION_NAME,
    generationVectors,
    httpAuthFile,
    httpAuthFileRequires,
    httpHeaderFile,
    httpHeaderFileRequires,
    invalidInputVectors,
    verificationFile,
    verificationFileRequires,
    type VectorInput,
    type VerificationVector
} from "./vectors";


function bytesOfHex(hex: string | undefined): Uint8Array | null {
    return hex === undefined
               ? null
               : Uint8Array.from(hex.match(/../g) ?? [], byte => parseInt(byte, 16));
}

function optionsOf(input: VectorInput): GenerateTOTPOptions {
    return {
        sharedSecret:         input.sharedSecret,
        validityTime:         input.validityTimeSeconds ?? null,
        totpLength:           input.totpLength          ?? null,
        alphabet:             input.alphabet            ?? null,
        timestamp:            input.unixTimestampMillis,
        hashAlgorithm:       (input.hashAlgorithm       ?? null) as TOTPHashAlgorithm | null,
        tlsExporterMaterial:  bytesOfHex(input.tlsExporterMaterialHex)
    };
}

function run(input: VectorInput) {
    return generateTOTPs(optionsOf(input));
}


describe("Vector files", () => {

    it("are loaded", () => {
        expect(generationVectors.length).toBeGreaterThanOrEqual(30);
        expect(invalidInputVectors.length).toBeGreaterThanOrEqual(15);
    });

    it("require only capabilities this harness knows about", () => {
        // A new capability in the vector files must fail here, so that it
        // cannot be skipped silently.
        const unknown = [ ...generationVectors.flatMap(vector => vector.requires ?? []),
                          ...httpAuthFileRequires,
                          ...httpHeaderFileRequires,
                          ...verificationFileRequires ]
            .filter(capability => !KNOWN_CAPABILITIES.has(capability));
        expect(unknown).toEqual([]);
    });

});


// The HTTP authentication vectors are gated as a whole file: should a
// capability they require ever be missing, the skip is declared here -
// visible, never silent.
describe.skipIf(httpAuthFileRequires.some(capability => !CAPABILITIES.has(capability)))("HTTP authentication vectors", () => {

    it("are loaded", () => {
        expect(httpAuthFile.vectors.length).       toBeGreaterThanOrEqual(5);
        expect(httpAuthFile.parseVectors.length).  toBeGreaterThanOrEqual(10);
        expect(httpAuthFile.invalidHeaders.length).toBeGreaterThanOrEqual(16);
    });

    // Round trip: the canonical header out, and the same credentials back in.
    for (const vector of httpAuthFile.vectors)
        it(`round-trip: ${vector.id}`, () => {
            expect(formatTOTPAuthorization(vector.input)).toBe(vector.expected.header);
            expect(parseTOTPAuthorization(vector.expected.header)).toEqual(vector.input);
        });

    for (const vector of httpAuthFile.parseVectors)
        it(`parse: ${vector.id}`, () => {
            expect(parseTOTPAuthorization(vector.header)).toEqual(vector.expected);
        });

    for (const vector of httpAuthFile.invalidHeaders)
        it(`reject: ${vector.id}`, () => {
            expect(() => parseTOTPAuthorization(vector.header)).toThrow();
        });

    for (const vector of httpAuthFile.invalidInputs ?? [])
        it(`reject input: ${vector.id}`, () => {
            expect(() => formatTOTPAuthorization(vector.input)).toThrow();
        });

});


describe.skipIf(httpHeaderFileRequires.some(capability => !CAPABILITIES.has(capability)))("TOTP request header vectors", () => {

    it("are loaded", () => {
        expect(httpHeaderFile.vectors.length).       toBeGreaterThanOrEqual(4);
        expect(httpHeaderFile.parseVectors.length).  toBeGreaterThanOrEqual(3);
        expect(httpHeaderFile.invalidHeaders.length).toBeGreaterThanOrEqual(10);
        expect(httpHeaderFile.invalidInputs.length). toBeGreaterThanOrEqual(4);
    });

    for (const vector of httpHeaderFile.vectors)
        it(`round-trip: ${vector.id}`, () => {
            expect(formatTOTPHeader(vector.input)).toBe(vector.expected.header);
            expect(parseTOTPHeader(vector.expected.header)).toEqual(vector.input);
        });

    for (const vector of httpHeaderFile.parseVectors)
        it(`parse: ${vector.id}`, () => {
            expect(parseTOTPHeader(vector.header)).toEqual(vector.expected);
        });

    for (const vector of httpHeaderFile.invalidHeaders)
        it(`reject: ${vector.id}`, () => {
            expect(() => parseTOTPHeader(vector.header)).toThrow();
        });

    for (const vector of httpHeaderFile.invalidInputs)
        it(`reject input: ${vector.id}`, () => {
            expect(() => formatTOTPHeader(vector.input)).toThrow();
        });

});


// What a server makes of TOTP.ts: it parses the header, looks up the login and
// has verifyTOTP() decide. The mapping and the answers are the server's part
// and stand here, the parsing and the verification are the library's.
function answer(authorization: string | null, tlsExporterMaterialHex?: string): VerificationVector["expected"] {

    if (authorization === null)
        return { outcome: "rejected" };

    let credentials: TOTPCredentials;

    try {
        credentials = parseTOTPAuthorization(authorization);
    } catch {
        return { outcome: "malformed" };
    }

    const { login, totp }                  = credentials;
    const { logins, unixTimestampMillis }  = verificationFile.verifier;
    const configuration                    = Object.hasOwn(logins, login) ? logins[login] : undefined;

    const requiresBinding   = configuration?.tlsChannelBinding ?? false;
    // Per section 5.3, a raw login stays raw even if the TLS connection exports material.
    const effectiveMaterial = requiresBinding ? bytesOfHex(tlsExporterMaterialHex) : null;

    const verified = configuration !== undefined &&
                     verifyTOTP(totp, {
                         ...optionsOf({ ...configuration, unixTimestampMillis }),
                         tlsExporterMaterial: effectiveMaterial,
                         tlsChannelBinding:   requiresBinding
                     });

    return verified
               ? { outcome: "accepted", login }
               : { outcome: "rejected" };

}

describe.skipIf(verificationFileRequires.some(capability => !CAPABILITIES.has(capability)))("HTTP verification vectors", () => {

    it("are loaded", () => {
        expect(verificationFile.vectors.length).toBeGreaterThanOrEqual(20);
    });

    for (const vector of verificationFile.vectors)
        it(`verify: ${vector.id}`, () => {
            expect(answer(vector.authorization, vector.tlsExporterMaterialHex)).toEqual(vector.expected);
        });

});


describe("Generation vectors", () => {

    // TOTP.ts runs totp-test-vectors.json of the specification's annex - the
    // same file the C#, Rust and Python harnesses run against, so a divergence
    // between implementations fails here instead of in the field.
    for (const vector of generationVectors) {

        const missing = (vector.requires ?? []).filter(capability => !CAPABILITIES.has(capability));

        if (missing.length > 0) {
            it.skip(`${vector.id} (requires: ${missing.join(", ")})`, () => {});
            continue;
        }

        it(vector.id, () => {

            const result = run(vector.input);

            expect(result).toEqual({
                previous:       vector.expected.previous,
                current:        vector.expected.current,
                next:           vector.expected.next,
                remainingTime:  vector.expected.remainingTimeSeconds,
                endTime:        vector.expected.endTimeUnixSeconds
            });

        });

    }

});


describe("Invalid input vectors", () => {

    for (const vector of invalidInputVectors) {

        if (vector.notApplicable?.includes(IMPLEMENTATION_NAME)) {
            it.skip(`${vector.id} (not representable in this API)`, () => {});
            continue;
        }

        if (vector.knownDeviations?.includes(IMPLEMENTATION_NAME)) {
            it.skip(`${vector.id} (documented deviation, see docs/spec-deviations.md)`, () => {});
            continue;
        }

        it(vector.id, () => {
            let caught: unknown;
            try {
                run(vector.input);
            } catch (error) {
                caught = error;
            }
            expect(caught).toBeInstanceOf(Error);
            expect((caught as Error).message.startsWith(vector.expectedError)).toBe(true);
        });

    }

});


describe("Format properties", () => {

    // Structural properties that hold for ALL inputs, beyond the pinned
    // example values of the vector files. The C# harness asserts the same
    // properties against Hermod.

    const sharedSecret = "secure!Charging!";
    const timestamp    = 1716423785000;

    it("defaults to HMAC-SHA256", () => {
        expect(generateTOTPs(sharedSecret, null, null, null, timestamp).current)
            .toBe(generateTOTPs(sharedSecret, null, null, null, timestamp, "sha256").current);
    });

    it("overlaps previous/current/next across adjacent slots", () => {
        const next0     = generateTOTPs(sharedSecret, null, null, null, timestamp).next;
        const current1  = generateTOTPs(sharedSecret, null, null, null, timestamp + 30_000).current;
        const previous2 = generateTOTPs(sharedSecret, null, null, null, timestamp + 60_000).previous;
        expect(current1).toBe(next0);
        expect(previous2).toBe(next0);
    });

    it("reads the hash as a ring buffer: position i + hashLength repeats position i", () => {
        const totp = generateTOTPs(sharedSecret, 30, 96, null, timestamp).current;
        expect(totp.slice(32, 64)).toBe(totp.slice(0, 32));
        expect(totp.slice(64, 96)).toBe(totp.slice(0, 32));
    });

    it("empty TLS exporter material equals no material", () => {
        const raw   = generateTOTPs({ sharedSecret, timestamp });
        const empty = generateTOTPs({ sharedSecret, timestamp, tlsExporterMaterial: new Uint8Array(0) });
        expect(empty).toEqual(raw);
    });

    it("channel binding changes every token", () => {
        const material = Uint8Array.from({ length: 32 }, (_, i) => i);
        const raw      = generateTOTPs({ sharedSecret, timestamp });
        const bound    = generateTOTPs({ sharedSecret, timestamp, tlsExporterMaterial: material });
        expect(bound.previous).not.toBe(raw.previous);
        expect(bound.current).not.toBe(raw.current);
        expect(bound.next).not.toBe(raw.next);
    });

    it("TLS exporter label is frozen", () => {
        expect(TLS_EXPORTER_LABEL).toBe("EXPORTER-Time-Based-One-Time-Password-v1");
    });

    // The vectors name the whitespace characters of spec section 3 and a few
    // that are none. This asks about every separator, control and format
    // character there is.
    it("takes for whitespace what the specification lists, and nothing else", () => {

        const whitespace = "\t\n\v\f\r \u00A0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200A\u2028\u2029\u202F\u205F\u3000";
        const rejected   = "\u0085\uFEFF";
        const error      = "The given shared secret must not contain any whitespace characters!";

        const token = (secret: string): string => {
            try {
                return generateTOTPs(secret, null, null, null, timestamp).current;
            } catch (e) {
                return (e as Error).message;
            }
        };

        const plain      = token(sharedSecret);
        const characters = Array.from({ length: 0x10000 }, (_, codeUnit) => String.fromCharCode(codeUnit))
                                .filter(character => /[\p{Z}\p{Cc}\p{Cf}]/u.test(character));

        expect(characters).toEqual(expect.arrayContaining([...whitespace, ...rejected]));

        for (const character of characters) {

            const name   = `U+${character.charCodeAt(0).toString(16).padStart(4, "0")}`;
            const actual = [character + sharedSecret, sharedSecret + character, `secure!${character}Charging!`].map(token);

            if (whitespace.includes(character))
                expect(actual, name).toEqual([plain, plain, error]);

            else if (rejected.includes(character))
                expect(actual, name).toEqual([error, error, error]);

            else {
                expect(actual.map(totp => totp.length), name).toEqual([12, 12, 12]);
                expect([actual[0], actual[2]],          name).not.toContain(plain);
            }

        }

    });

    it("takes the same specification whitespace list for alphabets and logins", () => {

        const whitespace  = "\t\n\v\f\r \u00A0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200A\u2028\u2029\u202F\u205F\u3000";
        const rejected    = "\u0085\uFEFF";
        const baseAlpha   = "0123456789";
        const baseLogin   = "station-01";
        const sampleTotp  = "CN63y502maVh";

        const plainAlpha  = generateTOTPs(sharedSecret, null, null, baseAlpha, timestamp).current;
        const plainHeader = formatTOTPAuthorization({ login: baseLogin, totp: sampleTotp });

        const characters  = Array.from({ length: 0x10000 }, (_, codeUnit) => String.fromCharCode(codeUnit))
                                 .filter(character => /[\p{Z}\p{Cc}\p{Cf}]/u.test(character));

        for (const character of characters) {
            const name = `U+${character.charCodeAt(0).toString(16).padStart(4, "0")}`;

            if (whitespace.includes(character)) {
                expect(generateTOTPs(sharedSecret, null, null, character + baseAlpha, timestamp).current, name).toBe(plainAlpha);
                expect(generateTOTPs(sharedSecret, null, null, baseAlpha + character, timestamp).current, name).toBe(plainAlpha);
                expect(() => generateTOTPs(sharedSecret, null, null, `0123${character}456789`, timestamp), name).toThrow();
                expect(formatTOTPAuthorization({ login: character + baseLogin, totp: sampleTotp }), name).toBe(plainHeader);
                expect(formatTOTPAuthorization({ login: baseLogin + character, totp: sampleTotp }), name).toBe(plainHeader);
            } else if (rejected.includes(character)) {
                expect(() => generateTOTPs(sharedSecret, null, null, character + baseAlpha, timestamp), name).toThrow();
                expect(() => generateTOTPs(sharedSecret, null, null, baseAlpha + character, timestamp), name).toThrow();
                expect(() => formatTOTPAuthorization({ login: character + baseLogin, totp: sampleTotp }), name).toThrow();
                expect(() => formatTOTPAuthorization({ login: baseLogin + character, totp: sampleTotp }), name).toThrow();
                expect(() => formatTOTPAuthorization({ login: `stat${character}ion`, totp: sampleTotp }), name).toThrow();
            } else {
                expect(() => generateTOTPs(sharedSecret, null, null, character + baseAlpha, timestamp), name).not.toThrow();
                expect(formatTOTPAuthorization({ login: character + baseLogin, totp: sampleTotp }), name).not.toBe(plainHeader);
            }
        }

    });

});
