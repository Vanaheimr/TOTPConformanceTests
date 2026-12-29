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

using System.Text;
using System.Net.Sockets;
using System.Collections.Concurrent;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.TOTP;
using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.WebSocket;

#endregion

namespace cloud.charging.open.TOTP.Conformance.tests
{

    /// <summary>
    /// Runs Hermod's server-side verification against the canonical
    /// verification vectors in totp-http-verification-vectors.json of the
    /// specification's annex - sections 5.3, 6.2 and 8 of
    /// totp-http-authentication.md: accepted, rejected (401) or malformed
    /// (400 or 401).
    ///
    /// Not a model of the verifier, the real one: a live WebSocketServer
    /// holding the vector file's logins in ClientTOTPConfig, its clock moved
    /// to the vector file's instant (Styx's Timestamp time travel), asked
    /// for an upgrade over plain TCP with each vector's Authorization header
    /// written byte for byte. Without TLS there is no exporter material, as
    /// the vector file assumes.
    /// </summary>
    [TestFixture, NonParallelizable]
    public class HttpVerificationVectorTests
    {

        #region Data

        private WebSocketServer?          server;
        private ConcurrentQueue<String?>  acceptedLogins  = new();

        #endregion

        #region (static) Vector sources

        public static IEnumerable<TestCaseData> Vectors()
            => VectorFiles.Verification.Vectors.Select(vector => new TestCaseData(vector).SetArgDisplayNames(vector.Id));

        #endregion


        #region Start/stop the verifier

        [OneTimeSetUp]
        public void StartVerifier()
        {

            server = new WebSocketServer(HTTPPort: IPPort.Zero, AutoStart: true);

            foreach (var (login, config) in VectorFiles.Verification.Verifier.Logins)
            {

                TOTPHashAlgorithm? hashAlgorithm = null;

                if (config.HashAlgorithm is not null)
                {
                    Assert.That(TOTPHashAlgorithmExtensions.TryParse(config.HashAlgorithm, out var parsed),
                                Is.True,
                                $"Unknown hash algorithm '{config.HashAlgorithm}'!");
                    hashAlgorithm = parsed;
                }

                server.ClientTOTPConfig[login] = new TOTPConfig(
                                                     config.SharedSecret,
                                                     config.ValidityTimeSeconds.HasValue
                                                         ? TimeSpan.FromSeconds(config.ValidityTimeSeconds.Value)
                                                         : null,
                                                     config.TotpLength,
                                                     config.Alphabet,
                                                     HashAlgorithm:      hashAlgorithm,
                                                     TLSChannelBinding:  config.TlsChannelBinding
                                                 );

            }

            // Accepted comes before the 101 goes out, so the login is in
            // here once the status line has arrived.
            server.OnWebSocketConnectionAccepted += (timestamp, webSocketServer, connection, sharedSubprotocols,
                                                     selectedSubprotocol, eventTrackingId, cancellationToken) => {
                acceptedLogins.Enqueue(connection.Login);
                return Task.CompletedTask;
            };

        }

        [OneTimeTearDown]
        public async Task StopVerifier()
        {

            Timestamp.Reset();

            if (server is not null)
            {
                await server.Shutdown(Wait: true);
                await server.DisposeAsync();
            }

        }

        [TearDown]
        public void ReturnToNormalTime()
        {
            Timestamp.Reset();
        }

        #endregion


        #region (private) MoveClockTo(UnixTimestampMillis)

        /// <summary>
        /// Set the verifier's clock to the given instant. The vector file keeps
        /// its instant well before the end of its slot for every login, so the
        /// milliseconds the request takes afterwards do not matter.
        /// </summary>
        private static void MoveClockTo(Int64 UnixTimestampMillis)
        {

            Timestamp.Reset();

            var offset = DateTimeOffset.FromUnixTimeMilliseconds(UnixTimestampMillis) - Timestamp.Now;

            if (offset < TimeSpan.Zero)
                Timestamp.TravelBackInTime   (offset);
            else
                Timestamp.TravelForwardInTime(offset);

        }

        #endregion

        #region (private) UpgradeAsync(Authorization)

        /// <summary>
        /// Ask for a WebSocket upgrade with the given Authorization header, or
        /// none, and return the status code of the answer.
        /// </summary>
        private async Task<(Int32 Status, String Headers)> UpgradeAsync(String? Authorization)
        {

            var port = server!.IPPort.ToUInt16();

            using var tcpClient = new TcpClient();
            await tcpClient.ConnectAsync("127.0.0.1", port);

            var stream  = tcpClient.GetStream();
            var request = new StringBuilder()
                              .Append("GET / HTTP/1.1\r\n")
                              .Append($"Host: 127.0.0.1:{port}\r\n")
                              .Append("Upgrade: websocket\r\n")
                              .Append("Connection: Upgrade\r\n")
                              .Append("Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n")
                              .Append("Sec-WebSocket-Version: 13\r\n");

            if (Authorization is not null)
                request.Append($"Authorization: {Authorization}\r\n");

            request.Append("\r\n");

            // UTF-8 rather than ASCII so a future malformed vector containing
            // non-ASCII bytes reaches Hermod intact instead of being replaced with '?'.
            await stream.WriteAsync(Encoding.UTF8.GetBytes(request.ToString()));

            var buffer    = new Byte[2048];
            var received  = new StringBuilder();

            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));

            while (!received.ToString().Contains("\r\n\r\n"))
            {
                var read = await stream.ReadAsync(buffer, timeout.Token);
                if (read == 0)
                    break;
                received.Append(Encoding.ASCII.GetString(buffer, 0, read));
            }

            var raw        = received.ToString();
            var statusLine = raw.Split("\r\n")[0];
            var parts      = statusLine.Split(' ');

            Assert.That(parts, Has.Length.GreaterThanOrEqualTo(2), $"No HTTP status line: '{statusLine}'!");

            return (Int32.Parse(parts[1]), raw);

        }

        #endregion


        [Test]
        public async Task ReconnectAcrossClockCorrectionAndKeyRotation()
        {
            const String login = "exchange-test-station";
            const Int64 epoch = 1716423785000;
            var oldConfig = new TOTPConfig("secure!Charging!", TimeSpan.FromSeconds(30));
            var newConfig = new TOTPConfig("rotation.second.public", TimeSpan.FromSeconds(60), 16);
            var logins = server!.ClientTOTPConfig;

            static String Header(TOTPConfig config, Int64 at)
                => TOTPAuthorization.Format(login,
                    org.GraphDefined.Vanaheimr.TOTP.TOTPGenerator.GenerateTOTPs(
                        config.SharedSecret, config.ValidityTime, config.Length,
                        TOTPTimestamp: DateTimeOffset.FromUnixTimeMilliseconds(at)).Current);

            async Task Connect(Int64 at, String header, Int32 expected)
            {
                MoveClockTo(at);
                acceptedLogins.Clear();
                var (status, _) = await UpgradeAsync(header);
                Assert.That(status, Is.EqualTo(expected));
                Assert.That(acceptedLogins.TryDequeue(out var identity), Is.EqualTo(expected == 101));
                if (expected == 101)
                    Assert.That(identity, Is.EqualTo(login));
            }

            try
            {
                logins[login] = oldConfig;
                var first = Header(oldConfig, epoch);
                await Connect(epoch, first, 101);
                await Connect(epoch + 60000, first, 401);
                await Connect(epoch + 60000, Header(oldConfig, epoch + 60000), 101);
                await Connect(epoch, first, 101);
                logins[login] = newConfig;
                await Connect(epoch, first, 401);
                await Connect(epoch, Header(newConfig, epoch), 101);
            }
            finally
            {
                logins.TryRemove(login, out _);
            }
        }

        #region FileIsLoadedAndApplicable

        [Test]
        public void FileIsLoadedAndApplicable()
        {

            Assert.Multiple(() => {

                Assert.That(VectorFiles.Verification.Requires,
                            Is.SubsetOf(VectorFiles.Capabilities),
                            "This harness lacks a capability the vector file requires!");

                Assert.That(VectorFiles.Verification.Verifier.Logins, Has.Count.GreaterThanOrEqualTo(2));
                Assert.That(VectorFiles.Verification.Vectors,         Has.Count.GreaterThanOrEqualTo(20));

                Assert.That(VectorFiles.Verification.Vectors.Select(vector => vector.Expected.Outcome),
                            Is.All.AnyOf("accepted", "rejected", "malformed"));

            });

        }

        #endregion

        #region VerifierAnswers (vector-driven)

        [TestCaseSource(nameof(Vectors))]
        public async Task VerifierAnswers(VerificationVector Vector)
        {

            acceptedLogins.Clear();

            MoveClockTo(VectorFiles.Verification.Verifier.UnixTimestampMillis);

            // Vectors carrying TLS v1.3 exporter material exercise Hermod's
            // verifier (TOTPIsTheOneOf) and TOTP.NET's VerifyTOTP directly,
            // since plain TCP has no TLS session to export keying material from.
            if (Vector.TlsExporterMaterialHex is not null)
            {
                var material = Convert.FromHexString(Vector.TlsExporterMaterialHex);
                String outcome;
                String? authenticatedLogin = null;

                if (Vector.Authorization is null)
                {
                    outcome = "rejected";
                }
                else if (!TOTPAuthorization.TryParse(Vector.Authorization, out var credentials))
                {
                    outcome = "malformed";
                }
                else if (server!.ClientTOTPConfig.TryGetValue(credentials.Login, out var config))
                {
                    var hermodOk = AWebSocketEndpoint.TOTPIsTheOneOf(config, credentials.TOTP, material);
                    var effectiveMaterial = config.TLSChannelBinding == true ? material : null;
                    var coreOk = org.GraphDefined.Vanaheimr.TOTP.TOTPGenerator.VerifyTOTP(
                        credentials.TOTP,
                        config.SharedSecret,
                        config.ValidityTime,
                        config.Length,
                        config.Alphabet,
                        Timestamp.Now,
                        effectiveMaterial,
                        config.HashAlgorithm,
                        config.TLSChannelBinding == true
                    );
                    Assert.That(coreOk, Is.EqualTo(hermodOk), "TOTP.NET and Hermod verifier must agree!");
                    outcome = hermodOk ? "accepted" : "rejected";
                    if (hermodOk)
                        authenticatedLogin = credentials.Login;
                }
                else
                {
                    outcome = "rejected";
                }

                Assert.That(outcome,            Is.EqualTo(Vector.Expected.Outcome));
                Assert.That(authenticatedLogin, Is.EqualTo(Vector.Expected.Login));
                return;
            }

            var (status, responseHeaders) = await UpgradeAsync(Vector.Authorization);

            switch (Vector.Expected.Outcome)
            {

                case "accepted":
                    Assert.That(status, Is.EqualTo(101), "accepted: 101 Switching Protocols");
                    Assert.That(acceptedLogins.TryDequeue(out var login), Is.True, "No connection was accepted!");
                    Assert.That(login, Is.EqualTo(Vector.Expected.Login), "The authenticated login");
                    break;

                case "rejected":
                    Assert.That(status, Is.EqualTo(401), "rejected: 401 Unauthorized");
                    Assert.That(responseHeaders, Does.Contain("WWW-Authenticate:").And.Contain("TOTP"),
                                "401 response should carry a WWW-Authenticate: TOTP challenge");
                    break;

                case "malformed":
                    Assert.That(status, Is.AnyOf(400, 401), "malformed: 400 Bad Request, or 401");
                    break;

                default:
                    Assert.Fail($"Unknown outcome '{Vector.Expected.Outcome}'!");
                    break;

            }

        }

        #endregion

    }

}
