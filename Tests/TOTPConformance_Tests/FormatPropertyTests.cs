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

#region Usings

using System.Globalization;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.TOTP;
using org.GraphDefined.Vanaheimr.Hermod;

using TOTPGenerator = org.GraphDefined.Vanaheimr.Hermod.TOTPGenerator;

#endregion

namespace cloud.charging.open.TOTP.Conformance.tests
{

    /// <summary>
    /// Structural properties of the frozen token format that hold for ALL
    /// inputs, beyond the pinned example values of the vector files.
    /// The TypeScript, Rust and Python harnesses assert the same properties.
    /// </summary>
    [TestFixture]
    public class FormatPropertyTests
    {

        private const           String          sharedSecret  = "secure!Charging!";
        private static readonly DateTimeOffset  timestamp     = DateTimeOffset.FromUnixTimeMilliseconds(1716423785000);


        #region DefaultHashAlgorithm_IsHMACSHA256

        [Test]
        public void DefaultHashAlgorithm_IsHMACSHA256()
        {

            var (_, byDefault,  _, _, _) = TOTPGenerator.GenerateTOTPs(sharedSecret, null, null, null, timestamp);
            var (_, explicitly, _, _, _) = TOTPGenerator.GenerateTOTPs(sharedSecret, null, null, null, timestamp, null, TOTPHashAlgorithm.SHA256);

            Assert.That(byDefault, Is.EqualTo(explicitly));

        }

        #endregion

        #region SingularAndPluralAPI_Agree

        [Test]
        public void SingularAndPluralAPI_Agree()
        {

            var (current1, remainingTime1, endTime1)    = TOTPGenerator.GenerateTOTP (sharedSecret, null, null, null, timestamp);
            var (_, current2, _, remainingTime2, endTime2) = TOTPGenerator.GenerateTOTPs(sharedSecret, null, null, null, timestamp);

            Assert.Multiple(() => {
                Assert.That(current1,        Is.EqualTo(current2));
                Assert.That(remainingTime1,  Is.EqualTo(remainingTime2));
                Assert.That(endTime1,        Is.EqualTo(endTime2));
            });

        }

        #endregion

        #region EmptyTLSExporterMaterial_EqualsNoMaterial

        /// <summary>
        /// An empty exporter material array means "no channel binding", not
        /// "an HMAC with an empty key".
        /// </summary>
        [Test]
        public void EmptyTLSExporterMaterial_EqualsNoMaterial()
        {

            var (_, withoutMaterial, _, _, _) = TOTPGenerator.GenerateTOTPs(sharedSecret, null, null, null, timestamp, null);
            var (_, withEmpty,       _, _, _) = TOTPGenerator.GenerateTOTPs(sharedSecret, null, null, null, timestamp, []);

            Assert.That(withEmpty, Is.EqualTo(withoutMaterial));

        }

        #endregion

        #region ChannelBinding_ChangesTheToken

        [Test]
        public void ChannelBinding_ChangesTheToken()
        {

            var material1 = Convert.FromHexString("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
            var material2 = Convert.FromHexString("ff0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1eff");

            var (_, unbound, _, _, _) = TOTPGenerator.GenerateTOTPs(sharedSecret, null, null, null, timestamp);
            var (_, bound1,  _, _, _) = TOTPGenerator.GenerateTOTPs(sharedSecret, null, null, null, timestamp, material1);
            var (_, bound2,  _, _, _) = TOTPGenerator.GenerateTOTPs(sharedSecret, null, null, null, timestamp, material2);

            Assert.Multiple(() => {
                Assert.That(bound1, Is.Not.EqualTo(unbound), "Binding must change the token.");
                Assert.That(bound2, Is.Not.EqualTo(bound1),  "Different TLS sessions must yield different tokens.");
            });

        }

        #endregion

        #region SlotChain_PreviousAndNextOverlapAcrossSlots

        /// <summary>
        /// The acceptance window works because "next" of slot n equals
        /// "current" of slot n+1 and "previous" of slot n+2.
        /// </summary>
        [Test]
        public void SlotChain_PreviousAndNextOverlapAcrossSlots()
        {

            var (_, _, next0, _, _)          = TOTPGenerator.GenerateTOTPs(sharedSecret, null, null, null, timestamp);
            var (_, current1, _, _, _)       = TOTPGenerator.GenerateTOTPs(sharedSecret, null, null, null, timestamp + TimeSpan.FromSeconds(30));
            var (previous2, _, _, _, _)      = TOTPGenerator.GenerateTOTPs(sharedSecret, null, null, null, timestamp + TimeSpan.FromSeconds(60));

            Assert.Multiple(() => {
                Assert.That(current1,   Is.EqualTo(next0));
                Assert.That(previous2,  Is.EqualTo(next0));
            });

        }

        #endregion

        #region RingBuffer_PositionRepeatsAfterHashLength

        /// <summary>
        /// The hash is read as a ring buffer: position i + hashLength repeats
        /// position i verbatim (length 96 = 3 x 32 bytes for SHA-256).
        /// </summary>
        [Test]
        public void RingBuffer_PositionRepeatsAfterHashLength()
        {

            var (current, _, _) = TOTPGenerator.GenerateTOTP(sharedSecret, TimeSpan.FromSeconds(30), 96, null, timestamp);

            Assert.Multiple(() => {
                Assert.That(current.Substring(32, 32), Is.EqualTo(current.Substring(0, 32)));
                Assert.That(current.Substring(64, 32), Is.EqualTo(current.Substring(0, 32)));
            });

        }

        #endregion

        #region UnknownHashAlgorithmEnumValue_Throws

        [Test]
        public void UnknownHashAlgorithmEnumValue_Throws()
        {

            var exception = Assert.Throws<ArgumentException>(
                                () => TOTPGenerator.GenerateTOTPs(sharedSecret, null, null, null, timestamp, null, (TOTPHashAlgorithm) 42)
                            );

            Assert.That(exception?.Message, Does.StartWith("The hash algorithm must be one of: sha256, sha384, sha512, sha3-256, sha3-384, sha3-512!"));

        }

        #endregion

        #region Whitespace_IsTheListOfTheSpecification

        /// <summary>
        /// The vectors name the whitespace characters of spec section 3 and a few
        /// that are none. This asks about every separator, control and format
        /// character there is: what is on the list is trimmed at the ends and
        /// rejected within, U+0085 and U+FEFF are rejected anywhere, and all the
        /// others are part of the shared secret.
        /// </summary>
        [Test]
        public void Whitespace_IsTheListOfTheSpecification()
        {

            const String whitespace  = "\t\n\v\f\r \u00A0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200A\u2028\u2029\u202F\u205F\u3000";
            const String rejected    = "\u0085\uFEFF";
            const String error       = "The given shared secret must not contain any whitespace characters!";

            static String Token(String SharedSecret)
            {
                try
                {
                    return TOTPGenerator.GenerateTOTPs(SharedSecret, null, null, null, timestamp).Current;
                }
                catch (ArgumentException e)
                {
                    return e.Message.Split(" (Parameter")[0];
                }
            }

            var plain       = Token(sharedSecret);
            var characters  = Enumerable.Range(0, 0x10000).
                                         Select(codeUnit  => (Char) codeUnit).
                                         Where (character => Char.GetUnicodeCategory(character)
                                                                 is UnicodeCategory.SpaceSeparator
                                                                 or UnicodeCategory.LineSeparator
                                                                 or UnicodeCategory.ParagraphSeparator
                                                                 or UnicodeCategory.Control
                                                                 or UnicodeCategory.Format).
                                         ToArray();

            Assert.That(characters, Is.SupersetOf(whitespace + rejected));

            Assert.Multiple(() => {
                foreach (var character in characters)
                {

                    var name      = $"U+{(Int32) character:X4}";
                    var leading   = Token(character + sharedSecret);
                    var trailing  = Token(sharedSecret + character);
                    var within    = Token("secure!" + character + "Charging!");

                    if (whitespace.Contains(character))
                    {
                        Assert.That(leading,   Is.EqualTo(plain), $"{name} is trimmed at the start");
                        Assert.That(trailing,  Is.EqualTo(plain), $"{name} is trimmed at the end");
                        Assert.That(within,    Is.EqualTo(error), $"{name} is rejected within");
                    }
                    else if (rejected.Contains(character))
                    {
                        Assert.That(leading,   Is.EqualTo(error), $"{name} is rejected at the start");
                        Assert.That(trailing,  Is.EqualTo(error), $"{name} is rejected at the end");
                        Assert.That(within,    Is.EqualTo(error), $"{name} is rejected within");
                    }
                    else
                    {
                        Assert.That(leading,   Has.Length.EqualTo(12).And.Not.EqualTo(plain), $"{name} is part of the secret at the start");
                        Assert.That(trailing,  Has.Length.EqualTo(12),                        $"{name} is accepted at the end");
                        Assert.That(within,    Has.Length.EqualTo(12).And.Not.EqualTo(plain), $"{name} is part of the secret within");
                    }

                }
            });

        }

        #endregion

        #region AlphabetAndLoginWhitespace_IsTheListOfTheSpecification

        /// <summary>
        /// Every BMP separator, control and format character obeys the exact
        /// specification whitespace rules for alphabets and Authorization: TOTP logins.
        /// </summary>
        [Test]
        public void AlphabetAndLoginWhitespace_IsTheListOfTheSpecification()
        {

            const String whitespace  = "\t\n\v\f\r \u00A0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200A\u2028\u2029\u202F\u205F\u3000";
            const String rejected    = "\u0085\uFEFF";
            const String baseAlpha   = "0123456789";
            const String baseLogin   = "station-01";
            const String sampleTotp  = "CN63y502maVh";

            var plainAlphaToken = TOTPGenerator.GenerateTOTPs(sharedSecret, null, null, baseAlpha, timestamp).Current;
            var plainAuthHeader = TOTPAuthorization.Format(baseLogin, sampleTotp);

            var characters = Enumerable.Range(0, 0x10000)
                                       .Select(codeUnit => (Char) codeUnit)
                                       .Where(character => Char.GetUnicodeCategory(character)
                                                               is UnicodeCategory.SpaceSeparator
                                                               or UnicodeCategory.LineSeparator
                                                               or UnicodeCategory.ParagraphSeparator
                                                               or UnicodeCategory.Control
                                                               or UnicodeCategory.Format)
                                       .ToArray();

            Assert.Multiple(() => {
                foreach (var character in characters)
                {
                    var name = $"U+{(Int32) character:X4}";

                    if (whitespace.Contains(character))
                    {
                        Assert.That(TOTPGenerator.GenerateTOTPs(sharedSecret, null, null, character + baseAlpha, timestamp).Current,
                                    Is.EqualTo(plainAlphaToken), $"alphabet leading {name}");
                        Assert.That(TOTPGenerator.GenerateTOTPs(sharedSecret, null, null, baseAlpha + character, timestamp).Current,
                                    Is.EqualTo(plainAlphaToken), $"alphabet trailing {name}");
                        Assert.Throws<ArgumentException>(
                            () => TOTPGenerator.GenerateTOTPs(sharedSecret, null, null, "0123" + character + "456789", timestamp),
                            $"alphabet inner {name}");

                        Assert.That(TOTPAuthorization.Format(character + baseLogin, sampleTotp),
                                    Is.EqualTo(plainAuthHeader), $"login leading {name}");
                        Assert.That(TOTPAuthorization.Format(baseLogin + character, sampleTotp),
                                    Is.EqualTo(plainAuthHeader), $"login trailing {name}");
                    }
                    else if (rejected.Contains(character))
                    {
                        Assert.Throws<ArgumentException>(
                            () => TOTPGenerator.GenerateTOTPs(sharedSecret, null, null, character + baseAlpha, timestamp),
                            $"alphabet leading rejected {name}");
                        Assert.Throws<ArgumentException>(
                            () => TOTPGenerator.GenerateTOTPs(sharedSecret, null, null, baseAlpha + character, timestamp),
                            $"alphabet trailing rejected {name}");

                        Assert.That(TOTPAuthorization.TryFormat(character + baseLogin, sampleTotp, out _), Is.False, $"login leading rejected {name}");
                        Assert.That(TOTPAuthorization.TryFormat(baseLogin + character, sampleTotp, out _), Is.False, $"login trailing rejected {name}");
                        Assert.That(TOTPAuthorization.TryFormat("stat" + character + "ion", sampleTotp, out _), Is.False, $"login inner rejected {name}");
                    }
                    else
                    {
                        Assert.DoesNotThrow(
                            () => TOTPGenerator.GenerateTOTPs(sharedSecret, null, null, character + baseAlpha, timestamp),
                            $"alphabet leading non-ws {name}");
                        Assert.That(TOTPAuthorization.Format(character + baseLogin, sampleTotp),
                                    Is.Not.EqualTo(plainAuthHeader), $"login leading non-ws {name}");
                    }
                }
            });

        }

        #endregion

        #region TLSExporterLabel_IsFrozen

        /// <summary>
        /// The TLS exporter label is part of the wire contract of the channel
        /// binding extension (spec section 6).
        /// </summary>
        [Test]
        public void TLSExporterLabel_IsFrozen()
        {
            Assert.That(TOTPGenerator.TLSExporterLabel,
                        Is.EqualTo("EXPORTER-Time-Based-One-Time-Password-v1"));
        }

        #endregion

    }

}
