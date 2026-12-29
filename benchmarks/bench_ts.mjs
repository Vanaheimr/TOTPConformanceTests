// Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
// This file is part of TOTPConformanceTests <https://github.com/Vanaheimr/TOTPConformanceTests>
// SPDX-License-Identifier: Apache-2.0

import { generateTOTPs, verifyTOTP } from "../libs/TOTP.TS/dist/index.js";

const SECRET = "secure!Charging!";
const TIMESTAMP = 1716423785000;
const EXPORTER = new Uint8Array(32).fill(0x42);

function welchT(a, b) {
  const na = a.length;
  const nb = b.length;
  let ma = 0;
  for (const x of a) ma += x;
  ma /= na;
  let mb = 0;
  for (const x of b) mb += x;
  mb /= nb;
  let va = 0;
  for (const x of a) va += (x - ma) ** 2;
  va /= na - 1;
  let vb = 0;
  for (const x of b) vb += (x - mb) ** 2;
  vb /= nb - 1;
  const denom = Math.sqrt(va / na + vb / nb);
  return denom === 0 ? 0 : (ma - mb) / denom;
}

function dudect(fnA, fnB, samples = 6000, batch = 4) {
  for (let i = 0; i < 400; i++) {
    fnA();
    fnB();
  }
  // Deterministic Fisher-Yates shuffle (LCG)
  const order = new Uint8Array(samples * 2);
  order.fill(1, samples);
  let state = 0x5eed2026;
  for (let i = order.length - 1; i > 0; i--) {
    state = (Math.imul(state, 1664525) + 1013904223) >>> 0;
    const j = state % (i + 1);
    const tmp = order[i];
    order[i] = order[j];
    order[j] = tmp;
  }

  const ta = [];
  const tb = [];
  for (let idx = 0; idx < order.length; idx++) {
    const t0 = process.hrtime.bigint();
    if (order[idx] === 0) {
      for (let b = 0; b < batch; b++) fnA();
      ta.push(Number(process.hrtime.bigint() - t0));
    } else {
      for (let b = 0; b < batch; b++) fnB();
      tb.push(Number(process.hrtime.bigint() - t0));
    }
  }

  const combined = ta.concat(tb).sort((x, y) => x - y);
  const cutoff = combined[Math.floor(combined.length * 0.95)];
  const ca = ta.filter((x) => x <= cutoff);
  const cb = tb.filter((x) => x <= cutoff);
  const t = welchT(ca, cb);
  return {
    t: Number(t.toFixed(3)),
    absT: Number(Math.abs(t).toFixed(3)),
    samplesPerClass: Math.min(ca.length, cb.length),
    pass: Math.abs(t) < 4.5,
  };
}

function bench(fn, iterations = 10000) {
  for (let i = 0; i < 500; i++) fn();
  const t0 = process.hrtime.bigint();
  for (let i = 0; i < iterations; i++) fn();
  const elapsedNs = Number(process.hrtime.bigint() - t0);
  return {
    usPerOp: Number(((elapsedNs / iterations) / 1000).toFixed(3)),
    opsPerSec: Number((iterations / (elapsedNs / 1e9)).toFixed(1)),
  };
}

const algs = ["sha256", "sha384", "sha512", "sha3-256", "sha3-384", "sha3-512"];
const benchmarks = {};
for (const alg of algs) {
  const opts = { sharedSecret: SECRET, hashAlgorithm: alg, timestamp: TIMESTAMP };
  benchmarks[`generate_${alg}`] = bench(() => generateTOTPs(opts));
}

const cbOpts = { sharedSecret: SECRET, timestamp: TIMESTAMP, tlsExporterMaterial: EXPORTER };
benchmarks.generate_sha256_tls_cb = bench(() => generateTOTPs(cbOpts));

const defaultOpts = { sharedSecret: SECRET, timestamp: TIMESTAMP };
const totps = generateTOTPs(defaultOpts);
benchmarks.verify_sha256 = bench(() => verifyTOTP(totps.current, defaultOpts));

const wrong0 = "!".repeat(totps.current.length);
const wrong11 = totps.current.slice(0, -1) + (totps.current.endsWith("!") ? "?" : "!");

const dudectResults = {
  prefix_0_vs_11: dudect(
    () => verifyTOTP(wrong0, defaultOpts),
    () => verifyTOTP(wrong11, defaultOpts)
  ),
  slot_prev_vs_next: dudect(
    () => verifyTOTP(totps.previous, defaultOpts),
    () => verifyTOTP(totps.next, defaultOpts)
  ),
};

console.log(JSON.stringify({ language: "typescript", runtime: process.version, benchmarks, dudect: dudectResults }));
