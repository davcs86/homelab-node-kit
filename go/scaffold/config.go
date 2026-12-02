// Package scaffold generates and maintains a tenant repository from its nodekit.yaml.
package scaffold

import (
	"bytes"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"

	"go.yaml.in/yaml/v3"
)

// ConfigFile is the answers file at the root of a tenant repository.
const ConfigFile = "nodekit.yaml"

// Config is a parsed and validated nodekit.yaml.
type Config struct {
	Kit         string   `yaml:"kit"`
	Name        string   `yaml:"name"`
	Parts       []string `yaml:"parts"`
	Store       string   `yaml:"store"`
	Identity    []string `yaml:"identity"`
	ACL         ACL      `yaml:"acl"`
	ServiceAuth string   `yaml:"service_auth"`
	Exposure    string   `yaml:"exposure"`
}

// ACL holds the access-control choices.
type ACL struct {
	ResourceGrants bool `yaml:"resource_grants"`
}

// The values this kit version generates. Known values that are not available yet are refused by name.
var (
	AvailableStores          = []string{"sqlite"}
	AvailableIdentitySources = []string{"local"}

	plannedParts   = []string{"ui", "mcp"}
	plannedStores  = []string{"postgres"}
	plannedSources = []string{"ldap", "sso"}
	serviceAuths   = []string{"token"}
	exposures      = []string{"private", "public"}
	tenantName     = regexp.MustCompile(`^[a-z][a-z0-9]*(-[a-z0-9]+)*$`)
	versionPattern = regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$`)
)

// maxTenantLength is the edge manifest's limit on a tenant name.
const maxTenantLength = 32

const notAvailable = "is not available in this kit version"

// ParseConfig decodes nodekit.yaml and refuses unknown keys and any choice this kit version cannot generate.
func ParseConfig(data []byte) (Config, error) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	var c Config
	if err := dec.Decode(&c); err != nil {
		return Config{}, fmt.Errorf("%s: %w", ConfigFile, err)
	}
	if err := c.validate(); err != nil {
		return Config{}, fmt.Errorf("%s: %w", ConfigFile, err)
	}
	return c, nil
}

func (c Config) validate() error {
	var errs []error
	if !versionPattern.MatchString(c.Kit) {
		errs = append(errs, fmt.Errorf("kit %q must be a version such as v1.4.0", c.Kit))
	}
	if !tenantName.MatchString(c.Name) || len(c.Name) > maxTenantLength {
		errs = append(errs, fmt.Errorf("name %q must match %s and be at most %d characters", c.Name, tenantName, maxTenantLength))
	}
	if !slices.Contains(c.Parts, "api") {
		errs = append(errs, errors.New("parts must contain api"))
	}
	errs = append(errs, choices("part", c.Parts, AvailableParts(), plannedParts)...)
	errs = append(errs, choices("store", []string{c.Store}, AvailableStores, plannedStores)...)
	if len(c.Identity) == 0 {
		errs = append(errs, errors.New("identity must name at least one source"))
	}
	errs = append(errs, choices("identity source", c.Identity, AvailableIdentitySources, plannedSources)...)
	switch {
	case c.ServiceAuth == "mtls":
		errs = append(errs, errors.New("service_auth mtls needs the home-VM manifest kind, which this kit version does not generate"))
	case !slices.Contains(serviceAuths, c.ServiceAuth):
		errs = append(errs, fmt.Errorf("unknown service_auth %q; use one of %v", c.ServiceAuth, serviceAuths))
	}
	if !slices.Contains(exposures, c.Exposure) {
		errs = append(errs, fmt.Errorf("unknown exposure %q; use one of %v", c.Exposure, exposures))
	}
	return errors.Join(errs...)
}

// choices refuses duplicates, planned values and unknown values, naming each.
func choices(kind string, values, available, planned []string) []error {
	var errs []error
	seen := map[string]bool{}
	for _, v := range values {
		switch {
		case seen[v]:
			errs = append(errs, fmt.Errorf("%s %q is listed twice", kind, v))
		case slices.Contains(available, v):
		case slices.Contains(planned, v):
			errs = append(errs, fmt.Errorf("%s %q %s", kind, v, notAvailable))
		default:
			errs = append(errs, fmt.Errorf("unknown %s %q; use one of %v", kind, v, available))
		}
		seen[v] = true
	}
	return errs
}

// AvailableParts returns the parts this kit version can generate, sorted.
func AvailableParts() []string {
	return slices.Sorted(maps.Keys(parts))
}
