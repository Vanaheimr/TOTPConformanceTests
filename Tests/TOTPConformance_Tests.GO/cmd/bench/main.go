// Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
// This file is part of TOTPConformanceTests <https://github.com/Vanaheimr/TOTPConformanceTests>
// SPDX-License-Identifier: Apache-2.0

// Go microbenchmark and dudect (Welch's t-test) constant-time verification.
package main

import (
	"encoding/json"
	"fmt"
	"math"
	"runtime"
	"sort"
	"strings"
	"time"

	totp "github.com/Vanaheimr/TOTP.GO"
)

const (
	secret    = "secure!Charging!"
	timestamp = int64(1716423785000)
)

type benchResult struct {
	UsPerOp   float64 `json:"usPerOp"`
	OpsPerSec float64 `json:"opsPerSec"`
}

type dudectResult struct {
	T               float64 `json:"t"`
	AbsT            float64 `json:"absT"`
	SamplesPerClass int     `json:"samplesPerClass"`
	Pass            bool    `json:"pass"`
}

func welchT(a, b []float64) float64 {
	na, nb := float64(len(a)), float64(len(b))
	var ma, mb float64
	for _, x := range a {
		ma += x
	}
	ma /= na
	for _, x := range b {
		mb += x
	}
	mb /= nb
	var va, vb float64
	for _, x := range a {
		d := x - ma
		va += d * d
	}
	va /= na - 1
	for _, x := range b {
		d := x - mb
		vb += d * d
	}
	vb /= nb - 1
	denom := math.Sqrt(va/na + vb/nb)
	if denom == 0 {
		return 0
	}
	return (ma - mb) / denom
}

var sinkBool bool
var sinkStr string

func dudect(fnA, fnB func() bool, samples, batch int) dudectResult {
	for i := 0; i < 500; i++ {
		sinkBool = fnA()
		sinkBool = fnB()
	}
	order := make([]byte, samples*2)
	for i := samples; i < len(order); i++ {
		order[i] = 1
	}
	state := uint32(0x5eed2026)
	for i := len(order) - 1; i > 0; i-- {
		state = state*1664525 + 1013904223
		j := int(state) % (i + 1)
		if j < 0 {
			j = -j
		}
		order[i], order[j] = order[j], order[i]
	}

	ta := make([]float64, 0, samples)
	tb := make([]float64, 0, samples)
	for _, cls := range order {
		t0 := time.Now()
		if cls == 0 {
			for b := 0; b < batch; b++ {
				sinkBool = fnA()
			}
			ta = append(ta, float64(time.Since(t0).Nanoseconds()))
		} else {
			for b := 0; b < batch; b++ {
				sinkBool = fnB()
			}
			tb = append(tb, float64(time.Since(t0).Nanoseconds()))
		}
	}

	combined := make([]float64, 0, len(ta)+len(tb))
	combined = append(combined, ta...)
	combined = append(combined, tb...)
	sort.Float64s(combined)
	cutoff := combined[(len(combined)*95)/100]

	var ca, cb []float64
	for _, x := range ta {
		if x <= cutoff {
			ca = append(ca, x)
		}
	}
	for _, x := range tb {
		if x <= cutoff {
			cb = append(cb, x)
		}
	}
	t := welchT(ca, cb)
	minN := len(ca)
	if len(cb) < minN {
		minN = len(cb)
	}
	return dudectResult{
		T:               math.Round(t*1000) / 1000,
		AbsT:            math.Round(math.Abs(t)*1000) / 1000,
		SamplesPerClass: minN,
		Pass:            math.Abs(t) < 4.5,
	}
}

func bench(fn func(), iterations int) benchResult {
	for i := 0; i < 1000; i++ {
		fn()
	}
	t0 := time.Now()
	for i := 0; i < iterations; i++ {
		fn()
	}
	elapsedNs := float64(time.Since(t0).Nanoseconds())
	usPerOp := (elapsedNs / float64(iterations)) / 1000.0
	opsPerSec := float64(iterations) / (elapsedNs / 1e9)
	return benchResult{
		UsPerOp:   math.Round(usPerOp*1000) / 1000,
		OpsPerSec: math.Round(opsPerSec*10) / 10,
	}
}

func main() {
	exporter := make([]byte, 32)
	for i := range exporter {
		exporter[i] = 0x42
	}

	algs := []totp.HashAlgorithm{
		totp.HashSHA256,
		totp.HashSHA384,
		totp.HashSHA512,
		totp.HashSHA3_256,
		totp.HashSHA3_384,
		totp.HashSHA3_512,
	}
	benchmarks := make(map[string]benchResult)
	for _, alg := range algs {
		opts := totp.NewOptions(secret).WithHashAlgorithm(alg)
		benchmarks["generate_"+string(alg)] = bench(func() {
			res, _ := totp.GenerateTOTPsAt(opts, timestamp)
			sinkStr = res.Current
		}, 40000)
	}

	cbOpts := totp.NewOptions(secret).WithTLSExporterMaterial(exporter)
	benchmarks["generate_sha256_tls_cb"] = bench(func() {
		res, _ := totp.GenerateTOTPsAt(cbOpts, timestamp)
		sinkStr = res.Current
	}, 40000)

	defaultOpts := totp.NewOptions(secret)
	totps, _ := totp.GenerateTOTPsAt(defaultOpts, timestamp)
	benchmarks["verify_sha256"] = bench(func() {
		sinkBool, _ = totp.VerifyTOTPAt(totps.Current, defaultOpts, timestamp)
	}, 40000)

	wrong0 := strings.Repeat("!", len(totps.Current))
	last := "!"
	if strings.HasSuffix(totps.Current, "!") {
		last = "?"
	}
	wrong11 := totps.Current[:len(totps.Current)-1] + last

	dudectResults := map[string]dudectResult{
		"prefix_0_vs_11": dudect(
			func() bool { ok, _ := totp.VerifyTOTPAt(wrong0, defaultOpts, timestamp); return ok },
			func() bool { ok, _ := totp.VerifyTOTPAt(wrong11, defaultOpts, timestamp); return ok },
			10000, 16,
		),
		"slot_prev_vs_next": dudect(
			func() bool { ok, _ := totp.VerifyTOTPAt(totps.Previous, defaultOpts, timestamp); return ok },
			func() bool { ok, _ := totp.VerifyTOTPAt(totps.Next, defaultOpts, timestamp); return ok },
			10000, 16,
		),
	}

	out := map[string]any{
		"language":   "go",
		"runtime":    runtime.Version() + " (" + runtime.GOOS + "/" + runtime.GOARCH + ")",
		"benchmarks": benchmarks,
		"dudect":     dudectResults,
	}
	data, _ := json.Marshal(out)
	fmt.Println(string(data))
}
