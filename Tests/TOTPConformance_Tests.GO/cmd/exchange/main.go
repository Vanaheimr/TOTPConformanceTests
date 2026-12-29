// Batch exchange adapter for public conformance fixtures.
package main

import (
	"encoding/json"
	"os"

	totp "github.com/Vanaheimr/TOTP.GO"
)

type request struct {
	JSON      string
	Token     *string
	Timestamp *int64
	Template  string
	Params    totp.URLTemplateValues
}

func execute(r request) any {
	c, err := totp.ParseConfigJSON(r.JSON)
	if err != nil {
		if r.Timestamp == nil {
			return nil
		}
		panic("invalid exchange configuration")
	}
	if r.Timestamp == nil {
		b, err := json.Marshal(c)
		if err != nil {
			panic(err)
		}
		return string(b)
	}
	if r.Token != nil {
		ok, err := totp.VerifyTOTPAt(*r.Token, c.ToOptions(), *r.Timestamp)
		if err != nil {
			panic(err)
		}
		return ok
	}
	triple, err := totp.GenerateTOTPsAt(c.ToOptions(), *r.Timestamp)
	if err != nil {
		panic(err)
	}
	if r.Template != "" {
		return totp.ProcessURLTemplate(r.Template, triple.Current, &r.Params)
	}
	return triple.Current
}

func main() {
	var rows []request
	if err := json.NewDecoder(os.Stdin).Decode(&rows); err != nil {
		panic(err)
	}
	encoder := json.NewEncoder(os.Stdout)
	for _, row := range rows {
		if err := encoder.Encode(execute(row)); err != nil {
			panic(err)
		}
	}
}
