// Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
// This file is part of TOTPConformanceTests <https://github.com/Vanaheimr/TOTPConformanceTests>
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text.Json;

using org.GraphDefined.Vanaheimr.TOTP;
using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.HTTP;

using CoreTOTP = org.GraphDefined.Vanaheimr.TOTP.TOTPGenerator;

const String secret = "secure!Charging!";
var timestamp       = DateTimeOffset.FromUnixTimeMilliseconds(1_716_423_785_000);
var exporter        = Enumerable.Repeat((Byte) 0x42, 32).ToArray();
var tickToNs        = 1_000_000_000.0 / Stopwatch.Frequency;

static Double WelchT(List<Double> a, List<Double> b)
{
    var na = (Double) a.Count;
    var nb = (Double) b.Count;
    var ma = a.Sum() / na;
    var mb = b.Sum() / nb;
    var va = a.Sum(x => (x - ma) * (x - ma)) / (na - 1.0);
    var vb = b.Sum(x => (x - mb) * (x - mb)) / (nb - 1.0);
    var denom = Math.Sqrt(va / na + vb / nb);
    return denom == 0.0 ? 0.0 : (ma - mb) / denom;
}

Object Dudect(Func<Boolean> fnA, Func<Boolean> fnB, Int32 samples = 8000, Int32 batch = 16)
{
    var sink = false;
    for (var i = 0; i < 600; i++)
    {
        sink ^= fnA();
        sink ^= fnB();
    }

    var order = new Byte[samples * 2];
    Array.Fill(order, (Byte) 1, samples, samples);
    var state = 0x5EED2026u;
    for (var i = order.Length - 1; i > 0; i--)
    {
        state = unchecked(state * 1664525u + 1013904223u);
        var j = (Int32) (state % (UInt32) (i + 1));
        (order[i], order[j]) = (order[j], order[i]);
    }

    var ta = new List<Double>(samples);
    var tb = new List<Double>(samples);
    foreach (var cls in order)
    {
        var t0 = Stopwatch.GetTimestamp();
        if (cls == 0)
        {
            for (var b = 0; b < batch; b++) sink ^= fnA();
            ta.Add((Stopwatch.GetTimestamp() - t0) * tickToNs);
        }
        else
        {
            for (var b = 0; b < batch; b++) sink ^= fnB();
            tb.Add((Stopwatch.GetTimestamp() - t0) * tickToNs);
        }
    }

    GC.KeepAlive(sink);
    var combined = ta.Concat(tb).OrderBy(x => x).ToList();
    var cutoff   = combined[(Int32) (combined.Count * 0.95)];
    var ca       = ta.Where(x => x <= cutoff).ToList();
    var cb       = tb.Where(x => x <= cutoff).ToList();
    var t        = WelchT(ca, cb);

    return new {
        t               = Math.Round(t, 3),
        absT            = Math.Round(Math.Abs(t), 3),
        samplesPerClass = Math.Min(ca.Count, cb.Count),
        pass            = Math.Abs(t) < 4.5
    };
}

Object Bench(Action fn, Int32 iterations = 40_000)
{
    for (var i = 0; i < 1000; i++) fn();
    var t0 = Stopwatch.GetTimestamp();
    for (var i = 0; i < iterations; i++) fn();
    var elapsedNs = (Stopwatch.GetTimestamp() - t0) * tickToNs;
    return new {
        usPerOp   = Math.Round((elapsedNs / iterations) / 1000.0, 3),
        opsPerSec = Math.Round(iterations / (elapsedNs / 1e9), 1)
    };
}

var algs = new (String Name, TOTPHashAlgorithm Alg)[] {
    ("sha256",   TOTPHashAlgorithm.SHA256),
    ("sha384",   TOTPHashAlgorithm.SHA384),
    ("sha512",   TOTPHashAlgorithm.SHA512),
    ("sha3-256", TOTPHashAlgorithm.SHA3_256),
    ("sha3-384", TOTPHashAlgorithm.SHA3_384),
    ("sha3-512", TOTPHashAlgorithm.SHA3_512)
};

var benchmarks = new Dictionary<String, Object>();
String sinkStr = "";
foreach (var (name, alg) in algs)
{
    var a = alg;
    benchmarks[$"generate_{name}"] = Bench(() => {
        sinkStr = CoreTOTP.GenerateTOTPs(secret, TOTPTimestamp: timestamp, HashAlgorithm: a).Current;
    });
}

benchmarks["generate_sha256_tls_cb"] = Bench(() => {
    sinkStr = CoreTOTP.GenerateTOTPs(secret, TOTPTimestamp: timestamp, TLSExporterMaterial: exporter).Current;
});

var totps = CoreTOTP.GenerateTOTPs(secret, TOTPTimestamp: timestamp);
var sinkBool = false;
benchmarks["verify_sha256"] = Bench(() => {
    sinkBool = CoreTOTP.VerifyTOTP(totps.Current, secret, TOTPTimestamp: timestamp);
});
GC.KeepAlive(sinkStr);
GC.KeepAlive(sinkBool);

var wrong0  = new String('!', totps.Current.Length);
var wrong11 = totps.Current[..^1] + (totps.Current[^1] == '!' ? '?' : '!');

// Hermod known-vs-unknown login timing mitigation check (TOTPAuthenticationScheme + PerformDummyVerification).
var knownConfig = new TOTPConfig(secret);
var scheme = new TOTPAuthenticationScheme(
    (login, _) => Task.FromResult<TOTPConfig?>(login == "alice" ? knownConfig : null),
    TimestampProvider: () => timestamp
);
var knownWrongCreds   = TOTPAuthorization.Format("alice",   wrong0)[5..];
var unknownWrongCreds = TOTPAuthorization.Format("unknown", wrong0)[5..];

var dudectResults = new Dictionary<String, Object> {
    ["prefix_0_vs_11"] = Dudect(
        () => CoreTOTP.VerifyTOTP(wrong0,  secret, TOTPTimestamp: timestamp),
        () => CoreTOTP.VerifyTOTP(wrong11, secret, TOTPTimestamp: timestamp)
    ),
    ["slot_prev_vs_next"] = Dudect(
        () => CoreTOTP.VerifyTOTP(totps.Previous, secret, TOTPTimestamp: timestamp),
        () => CoreTOTP.VerifyTOTP(totps.Next,     secret, TOTPTimestamp: timestamp)
    ),
    ["hermod_known_vs_unknown_login"] = Dudect(
        () => scheme.AuthenticateAsync(knownWrongCreds,   HTTPMethod.GET, "/", CancellationToken.None).GetAwaiter().GetResult() is not null,
        () => scheme.AuthenticateAsync(unknownWrongCreds, HTTPMethod.GET, "/", CancellationToken.None).GetAwaiter().GetResult() is not null,
        samples: 5000,
        batch:   8
    )
};

Console.WriteLine(JsonSerializer.Serialize(new {
    language   = "csharp",
    runtime    = RuntimeInformation.FrameworkDescription,
    benchmarks,
    dudect     = dudectResults
}));
