package config_test

import (
	"strings"
	"testing"
	"time"

	"github.com/davcs86/homelab-node-kit/go/config"
)

type spec struct {
	Addr    string        `env:"ADDR" default:":8080"`
	Token   string        `env:"API_TOKEN,required"`
	Workers int           `env:"WORKERS" default:"4"`
	Debug   bool          `env:"DEBUG"`
	Timeout time.Duration `env:"TIMEOUT" default:"5s"`
	ignored string
}

func env(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func TestLoadTypedFields(t *testing.T) {
	var s spec
	err := config.Load(env(map[string]string{"API_TOKEN": "t", "WORKERS": "8", "DEBUG": "true"}), &s)
	if err != nil {
		t.Fatal(err)
	}
	want := spec{Addr: ":8080", Token: "t", Workers: 8, Debug: true, Timeout: 5 * time.Second}
	if s != want {
		t.Fatalf("got %+v, want %+v", s, want)
	}
}

func TestRequiredVariableMissing(t *testing.T) {
	var s spec
	err := config.Load(env(nil), &s)
	if err == nil || !strings.Contains(err.Error(), "API_TOKEN") {
		t.Fatalf("error %v does not name API_TOKEN", err)
	}
}

func TestConfigErrorNeverContainsTheValue(t *testing.T) {
	const value = "hunter2-not-a-number"
	var s spec
	err := config.Load(env(map[string]string{"API_TOKEN": "t", "WORKERS": value, "DEBUG": value, "TIMEOUT": value}), &s)
	if err == nil {
		t.Fatal("bad values accepted")
	}
	for _, name := range []string{"WORKERS", "DEBUG", "TIMEOUT"} {
		if !strings.Contains(err.Error(), name) {
			t.Fatalf("error %q does not name %s", err, name)
		}
	}
	if strings.Contains(err.Error(), "hunter2") {
		t.Fatalf("error carries the value: %q", err)
	}
}

func TestSpecMustBeStructPointer(t *testing.T) {
	if err := config.Load(env(nil), spec{}); err == nil {
		t.Fatal("non-pointer spec accepted")
	}
	var bad struct {
		F []string `env:"F"`
	}
	if err := config.Load(env(nil), &bad); err == nil {
		t.Fatal("unsupported field type accepted")
	}
}

func TestUnknownTagOptionRefused(t *testing.T) {
	var s struct {
		Token string `env:"API_TOKEN,requird"`
	}
	err := config.Load(env(nil), &s)
	if err == nil || !strings.Contains(err.Error(), "API_TOKEN") {
		t.Fatalf("error %v does not refuse the option naming API_TOKEN", err)
	}
}
