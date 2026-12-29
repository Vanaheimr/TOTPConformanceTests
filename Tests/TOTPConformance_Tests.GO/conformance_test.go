// Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
// This file is part of TOTPConformanceTests <https://github.com/Vanaheimr/TOTPConformanceTests>
// SPDX-License-Identifier: Apache-2.0

// Runs TOTP.GO against the canonical vectors: the normative annex in the
// libs/specification submodule. The counterpart to the C#, TypeScript, Rust,
// and Python harnesses, with one subtest per vector.
package conformance_test

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	totp "github.com/Vanaheimr/TOTP.GO"
)

const implementationName = "totp.go"

var (
	capabilities = map[string]bool{
		"tlsChannelBinding":  true,
		"httpAuthentication": true,
		"httpTotpHeader":     true,
		"httpVerification":   true,
	}
	knownCapabilities = map[string]bool{
		"tlsChannelBinding":  true,
		"httpAuthentication": true,
		"httpTotpHeader":     true,
		"httpVerification":   true,
	}
)

var vectorsDir = filepath.Join("..", "..", "libs", "specification", "TimeBasedOneTimePasswords", "test-vectors")

type generationFile struct {
	Requires []string           `json:"requires"`
	Vectors  []generationVector `json:"vectors"`
}

type generationVector struct {
	ID          string          `json:"id"`
	Description string          `json:"description"`
	Requires    []string        `json:"requires"`
	Input       generationInput `json:"input"`
	Expected    struct {
		Previous             string `json:"previous"`
		Current              string `json:"current"`
		Next                 string `json:"next"`
		RemainingTimeSeconds int64  `json:"remainingTimeSeconds"`
		EndTimeUnixSeconds   int64  `json:"endTimeUnixSeconds"`
	} `json:"expected"`
}

type generationInput struct {
	SharedSecret           string   `json:"sharedSecret"`
	UnixTimestampMillis    int64    `json:"unixTimestampMillis"`
	ValidityTimeSeconds    *float64 `json:"validityTimeSeconds"`
	TOTPLength             *float64 `json:"totpLength"`
	Alphabet               *string  `json:"alphabet"`
	HashAlgorithm          *string  `json:"hashAlgorithm"`
	TLSExporterMaterialHex *string  `json:"tlsExporterMaterialHex"`
}

type invalidFile struct {
	Requires []string `json:"requires"`
	Vectors  []struct {
		ID              string          `json:"id"`
		Description     string          `json:"description"`
		Input           generationInput `json:"input"`
		ExpectedError   string          `json:"expectedError"`
		NotApplicable   []string        `json:"notApplicable"`
		KnownDeviations []string        `json:"knownDeviations"`
	} `json:"vectors"`
}

type httpAuthFile struct {
	Requires []string `json:"requires"`
	Vectors  []struct {
		ID    string `json:"id"`
		Input struct {
			Login string `json:"login"`
			TOTP  string `json:"totp"`
		} `json:"input"`
		Expected struct {
			Header string `json:"header"`
		} `json:"expected"`
	} `json:"vectors"`
	ParseVectors []struct {
		ID       string `json:"id"`
		Header   string `json:"header"`
		Expected struct {
			Login string `json:"login"`
			TOTP  string `json:"totp"`
		} `json:"expected"`
	} `json:"parseVectors"`
	InvalidHeaders []struct {
		ID     string `json:"id"`
		Header string `json:"header"`
	} `json:"invalidHeaders"`
	InvalidInputs []struct {
		ID    string `json:"id"`
		Input struct {
			Login string `json:"login"`
			TOTP  string `json:"totp"`
		} `json:"input"`
	} `json:"invalidInputs"`
}

type httpHeaderFile struct {
	Requires []string `json:"requires"`
	Vectors  []struct {
		ID    string `json:"id"`
		Input struct {
			Type  uint8  `json:"type"`
			Value string `json:"value"`
		} `json:"input"`
		Expected struct {
			Header string `json:"header"`
		} `json:"expected"`
	} `json:"vectors"`
	ParseVectors []struct {
		ID       string `json:"id"`
		Header   string `json:"header"`
		Expected struct {
			Type  uint8  `json:"type"`
			Value string `json:"value"`
		} `json:"expected"`
	} `json:"parseVectors"`
	InvalidHeaders []struct {
		ID     string `json:"id"`
		Header string `json:"header"`
	} `json:"invalidHeaders"`
	InvalidInputs []struct {
		ID    string `json:"id"`
		Input struct {
			Type  uint8  `json:"type"`
			Value string `json:"value"`
		} `json:"input"`
	} `json:"invalidInputs"`
}

type verifierLoginConfig struct {
	SharedSecret        string  `json:"sharedSecret"`
	ValidityTimeSeconds *int64  `json:"validityTimeSeconds"`
	TOTPLength          *int    `json:"totpLength"`
	Alphabet            *string `json:"alphabet"`
	HashAlgorithm       *string `json:"hashAlgorithm"`
	TLSChannelBinding   bool    `json:"tlsChannelBinding"`
}

type httpVerificationFile struct {
	Requires []string `json:"requires"`
	Verifier struct {
		UnixTimestampMillis int64                          `json:"unixTimestampMillis"`
		Logins              map[string]verifierLoginConfig `json:"logins"`
	} `json:"verifier"`
	Vectors []struct {
		ID                     string  `json:"id"`
		Description            string  `json:"description"`
		Authorization          *string `json:"authorization"`
		TLSExporterMaterialHex *string `json:"tlsExporterMaterialHex"`
		Expected               struct {
			Outcome string `json:"outcome"`
			Login   string `json:"login"`
		} `json:"expected"`
	} `json:"vectors"`
}

func loadVectorFile(t *testing.T, name string, target any) {
	t.Helper()
	path := filepath.Join(vectorsDir, name)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%s not found (submodules checked out?): %v", path, err)
	}
	if err := json.Unmarshal(raw, target); err != nil {
		t.Fatalf("failed to decode %s: %v", path, err)
	}
}

func missingCapabilities(t *testing.T, reqs []string) []string {
	t.Helper()
	var missing []string
	for _, cap := range reqs {
		if !knownCapabilities[cap] {
			t.Fatalf("unknown capability %q in vector file", cap)
		}
		if !capabilities[cap] {
			missing = append(missing, cap)
		}
	}
	return missing
}

func optionsFromInput(t *testing.T, inp generationInput) totp.Options {
	t.Helper()
	opts := totp.NewOptions(inp.SharedSecret)
	if inp.ValidityTimeSeconds != nil {
		d := time.Duration(math.Round(*inp.ValidityTimeSeconds * float64(time.Second)))
		opts.ValidityTime = &d
	}
	if inp.TOTPLength != nil {
		l := int(*inp.TOTPLength)
		opts.TOTPLength = &l
	}
	if inp.Alphabet != nil {
		a := *inp.Alphabet
		opts.Alphabet = &a
	}
	if inp.HashAlgorithm != nil {
		alg := totp.HashAlgorithm(*inp.HashAlgorithm)
		opts.HashAlgorithm = &alg
	}
	if inp.TLSExporterMaterialHex != nil {
		material, err := hex.DecodeString(*inp.TLSExporterMaterialHex)
		if err != nil {
			t.Fatalf("invalid hex material %q: %v", *inp.TLSExporterMaterialHex, err)
		}
		opts.TLSExporterMaterial = material
	}
	return opts
}

func TestCapabilitiesKnown(t *testing.T) {
	for _, name := range []string{
		"totp-test-vectors.json",
		"totp-invalid-inputs.json",
		"totp-http-auth-vectors.json",
		"totp-http-header-vectors.json",
		"totp-http-verification-vectors.json",
	} {
		var meta struct {
			Requires []string `json:"requires"`
			Vectors  []struct {
				Requires []string `json:"requires"`
			} `json:"vectors"`
		}
		loadVectorFile(t, name, &meta)
		_ = missingCapabilities(t, meta.Requires)
		for _, v := range meta.Vectors {
			_ = missingCapabilities(t, v.Requires)
		}
	}
}

func TestGenerationVectors(t *testing.T) {
	var file generationFile
	loadVectorFile(t, "totp-test-vectors.json", &file)
	if len(file.Vectors) < 30 {
		t.Fatalf("expected at least 30 generation vectors, got %d", len(file.Vectors))
	}

	for _, v := range file.Vectors {
		t.Run(v.ID, func(t *testing.T) {
			if miss := missingCapabilities(t, v.Requires); len(miss) > 0 {
				t.Skipf("requires: %v", miss)
			}
			got, err := totp.GenerateTOTPsAt(optionsFromInput(t, v.Input), v.Input.UnixTimestampMillis)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got.Previous != v.Expected.Previous {
				t.Errorf("previous = %q, want %q", got.Previous, v.Expected.Previous)
			}
			if got.Current != v.Expected.Current {
				t.Errorf("current = %q, want %q", got.Current, v.Expected.Current)
			}
			if got.Next != v.Expected.Next {
				t.Errorf("next = %q, want %q", got.Next, v.Expected.Next)
			}
			if got.RemainingTime != v.Expected.RemainingTimeSeconds {
				t.Errorf("remainingTime = %d, want %d", got.RemainingTime, v.Expected.RemainingTimeSeconds)
			}
			if got.EndTime != v.Expected.EndTimeUnixSeconds {
				t.Errorf("endTime = %d, want %d", got.EndTime, v.Expected.EndTimeUnixSeconds)
			}
		})
	}
}

func TestInvalidInputVectors(t *testing.T) {
	var file invalidFile
	loadVectorFile(t, "totp-invalid-inputs.json", &file)
	if len(file.Vectors) < 15 {
		t.Fatalf("expected at least 15 invalid-input vectors, got %d", len(file.Vectors))
	}

	for _, v := range file.Vectors {
		t.Run(v.ID, func(t *testing.T) {
			if slices.Contains(v.NotApplicable, implementationName) {
				t.Skip("not representable in this API")
			}
			if slices.Contains(v.KnownDeviations, implementationName) {
				t.Skip("documented deviation, see docs/spec-deviations.md")
			}
			_, err := totp.GenerateTOTPsAt(optionsFromInput(t, v.Input), v.Input.UnixTimestampMillis)
			if err == nil {
				t.Fatalf("expected error %q, got nil", v.ExpectedError)
			}
			var totpErr *totp.TotpError
			if !errors.As(err, &totpErr) {
				t.Fatalf("expected *totp.TotpError, got %T (%v)", err, err)
			}
			if err.Error() != v.ExpectedError {
				t.Errorf("error = %q, want %q", err.Error(), v.ExpectedError)
			}
		})
	}
}

func TestHTTPAuthVectors(t *testing.T) {
	var file httpAuthFile
	loadVectorFile(t, "totp-http-auth-vectors.json", &file)
	if miss := missingCapabilities(t, file.Requires); len(miss) > 0 {
		t.Skipf("requires: %v", miss)
	}

	for _, v := range file.Vectors {
		t.Run("roundtrip/"+v.ID, func(t *testing.T) {
			header, err := totp.FormatAuthorization(v.Input.Login, v.Input.TOTP)
			if err != nil {
				t.Fatalf("FormatAuthorization failed: %v", err)
			}
			if header != v.Expected.Header {
				t.Errorf("header = %q, want %q", header, v.Expected.Header)
			}
			parsed, err := totp.ParseAuthorization(header)
			if err != nil {
				t.Fatalf("ParseAuthorization failed: %v", err)
			}
			if parsed.Login != v.Input.Login || parsed.TOTP != v.Input.TOTP {
				t.Errorf("parsed = (%q, %q), want (%q, %q)", parsed.Login, parsed.TOTP, v.Input.Login, v.Input.TOTP)
			}
		})
	}

	for _, v := range file.ParseVectors {
		t.Run("parse/"+v.ID, func(t *testing.T) {
			parsed, err := totp.ParseAuthorization(v.Header)
			if err != nil {
				t.Fatalf("ParseAuthorization failed: %v", err)
			}
			if parsed.Login != v.Expected.Login || parsed.TOTP != v.Expected.TOTP {
				t.Errorf("parsed = (%q, %q), want (%q, %q)", parsed.Login, parsed.TOTP, v.Expected.Login, v.Expected.TOTP)
			}
		})
	}

	for _, v := range file.InvalidHeaders {
		t.Run("reject/"+v.ID, func(t *testing.T) {
			_, err := totp.ParseAuthorization(v.Header)
			var authErr *totp.AuthorizationError
			if !errors.As(err, &authErr) {
				t.Fatalf("expected *totp.AuthorizationError for %q, got %v", v.Header, err)
			}
		})
	}

	for _, v := range file.InvalidInputs {
		t.Run("reject-input/"+v.ID, func(t *testing.T) {
			_, err := totp.FormatAuthorization(v.Input.Login, v.Input.TOTP)
			var authErr *totp.AuthorizationError
			if !errors.As(err, &authErr) {
				t.Fatalf("expected *totp.AuthorizationError, got %v", err)
			}
		})
	}
}

func TestHTTPHeaderVectors(t *testing.T) {
	var file httpHeaderFile
	loadVectorFile(t, "totp-http-header-vectors.json", &file)
	if miss := missingCapabilities(t, file.Requires); len(miss) > 0 {
		t.Skipf("requires: %v", miss)
	}

	for _, v := range file.Vectors {
		t.Run("roundtrip/"+v.ID, func(t *testing.T) {
			header, err := totp.FormatHeader(totp.HeaderType(v.Input.Type), v.Input.Value)
			if err != nil {
				t.Fatalf("FormatHeader failed: %v", err)
			}
			if header != v.Expected.Header {
				t.Errorf("header = %q, want %q", header, v.Expected.Header)
			}
			parsed, err := totp.ParseHeader(header)
			if err != nil {
				t.Fatalf("ParseHeader failed: %v", err)
			}
			if parsed.Type != totp.HeaderType(v.Input.Type) || parsed.Value != v.Input.Value {
				t.Errorf("parsed = (%d, %q), want (%d, %q)", parsed.Type, parsed.Value, v.Input.Type, v.Input.Value)
			}
		})
	}

	for _, v := range file.ParseVectors {
		t.Run("parse/"+v.ID, func(t *testing.T) {
			parsed, err := totp.ParseHeader(v.Header)
			if err != nil {
				t.Fatalf("ParseHeader failed: %v", err)
			}
			if parsed.Type != totp.HeaderType(v.Expected.Type) || parsed.Value != v.Expected.Value {
				t.Errorf("parsed = (%d, %q), want (%d, %q)", parsed.Type, parsed.Value, v.Expected.Type, v.Expected.Value)
			}
		})
	}

	for _, v := range file.InvalidHeaders {
		t.Run("reject/"+v.ID, func(t *testing.T) {
			_, err := totp.ParseHeader(v.Header)
			var hdrErr *totp.HeaderError
			if !errors.As(err, &hdrErr) {
				t.Fatalf("expected *totp.HeaderError for %q, got %v", v.Header, err)
			}
		})
	}

	for _, v := range file.InvalidInputs {
		t.Run("reject-input/"+v.ID, func(t *testing.T) {
			_, err := totp.FormatHeader(totp.HeaderType(v.Input.Type), v.Input.Value)
			var hdrErr *totp.HeaderError
			if !errors.As(err, &hdrErr) {
				t.Fatalf("expected *totp.HeaderError, got %v", err)
			}
		})
	}
}

func TestHTTPVerificationVectors(t *testing.T) {
	var file httpVerificationFile
	loadVectorFile(t, "totp-http-verification-vectors.json", &file)
	if miss := missingCapabilities(t, file.Requires); len(miss) > 0 {
		t.Skipf("requires: %v", miss)
	}
	if len(file.Vectors) < 20 {
		t.Fatalf("expected at least 20 verification vectors, got %d", len(file.Vectors))
	}

	for _, v := range file.Vectors {
		t.Run(v.ID, func(t *testing.T) {
			outcome, login := verifyRequest(t, file.Verifier.UnixTimestampMillis, file.Verifier.Logins, v.Authorization, v.TLSExporterMaterialHex)
			if outcome != v.Expected.Outcome || login != v.Expected.Login {
				t.Errorf("got (%q, %q), want (%q, %q)", outcome, login, v.Expected.Outcome, v.Expected.Login)
			}
		})
	}
}

func verifyRequest(
	t *testing.T,
	clockMillis int64,
	logins map[string]verifierLoginConfig,
	authorization *string,
	tlsExporterMaterialHex *string,
) (outcome string, login string) {
	t.Helper()
	if authorization == nil {
		return "rejected", ""
	}
	creds, err := totp.ParseAuthorization(*authorization)
	if err != nil {
		return "malformed", ""
	}
	cfg, exists := logins[creds.Login]
	if !exists {
		return "rejected", ""
	}

	opts := totp.NewOptions(cfg.SharedSecret).WithTLSChannelBinding(cfg.TLSChannelBinding)
	if cfg.ValidityTimeSeconds != nil {
		opts = opts.WithValiditySeconds(*cfg.ValidityTimeSeconds)
	}
	if cfg.TOTPLength != nil {
		opts = opts.WithLength(*cfg.TOTPLength)
	}
	if cfg.Alphabet != nil {
		opts = opts.WithAlphabet(*cfg.Alphabet)
	}
	if cfg.HashAlgorithm != nil {
		opts = opts.WithHashAlgorithm(totp.HashAlgorithm(*cfg.HashAlgorithm))
	}
	if cfg.TLSChannelBinding && tlsExporterMaterialHex != nil && *tlsExporterMaterialHex != "" {
		material, err := hex.DecodeString(*tlsExporterMaterialHex)
		if err != nil {
			t.Fatalf("invalid hex material: %v", err)
		}
		opts = opts.WithTLSExporterMaterial(material)
	}

	accepted, err := totp.VerifyTOTPAt(creds.TOTP, opts, clockMillis)
	if err != nil {
		t.Fatalf("VerifyTOTPAt returned unexpected error: %v", err)
	}
	if accepted {
		return "accepted", creds.Login
	}
	return "rejected", ""
}
