// Package config loads a service's settings from environment variables.
package config

import (
	"errors"
	"fmt"
	"reflect"
	"strconv"
	"strings"
	"time"
)

var durationType = reflect.TypeFor[time.Duration]()

// Load fills spec's fields tagged `env:"NAME"` or `env:"NAME,required"`, else from `default:"..."`.
// An error names the variable and never contains its value.
func Load(getenv func(string) string, spec any) error {
	v := reflect.ValueOf(spec)
	if v.Kind() != reflect.Pointer || v.IsNil() || v.Elem().Kind() != reflect.Struct {
		return errors.New("config: spec must be a non-nil pointer to a struct")
	}
	v = v.Elem()
	var errs []error
	for i := range v.NumField() {
		f := v.Type().Field(i)
		tag, ok := f.Tag.Lookup("env")
		if !ok {
			continue
		}
		name, opt, _ := strings.Cut(tag, ",")
		if opt != "" && opt != "required" {
			errs = append(errs, fmt.Errorf("config: %s: unknown tag option, the only one is required", name))
			continue
		}
		if !f.IsExported() || !supported(f.Type) {
			errs = append(errs, fmt.Errorf("config: %s: field %s must be exported and a string, bool, int or time.Duration", name, f.Name))
			continue
		}
		raw := getenv(name)
		if raw == "" {
			raw = f.Tag.Get("default")
		}
		if raw == "" {
			if opt == "required" {
				errs = append(errs, fmt.Errorf("config: %s is required", name))
			}
			continue
		}
		if err := set(v.Field(i), raw); err != nil {
			errs = append(errs, fmt.Errorf("config: %s: %w", name, err))
		}
	}
	return errors.Join(errs...)
}

// set must not wrap a strconv or time error: those quote the value.
func set(field reflect.Value, raw string) error {
	switch {
	case field.Type() == durationType:
		d, err := time.ParseDuration(raw)
		if err != nil {
			return errors.New("not a duration, for example 30s")
		}
		field.SetInt(int64(d))
	case field.Kind() == reflect.String:
		field.SetString(raw)
	case field.Kind() == reflect.Bool:
		b, err := strconv.ParseBool(raw)
		if err != nil {
			return errors.New("not a boolean, use true or false")
		}
		field.SetBool(b)
	default:
		n, err := strconv.Atoi(raw)
		if err != nil {
			return errors.New("not an integer")
		}
		field.SetInt(int64(n))
	}
	return nil
}

func supported(t reflect.Type) bool {
	return t == durationType || t.Kind() == reflect.String || t.Kind() == reflect.Bool || t.Kind() == reflect.Int
}
