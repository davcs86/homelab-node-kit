// Package scaffold generates and maintains a tenant repository from its nodekit.yaml.
package scaffold

import (
	"bytes"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
)

// ConfigFile is the answers file at the root of a tenant repository.
const ConfigFile = "nodekit.yaml"

// Config is a parsed and validated nodekit.yaml.
type Config struct {
	Kit         string   `yaml:"kit"`
	Name        string   `yaml:"name"`
	Repository  string   `yaml:"repository"`
	Module      string   `yaml:"module"`
	Image       Image    `yaml:"image"`
	Parts       []string `yaml:"parts"`
	Store       string   `yaml:"store"`
	Identity    []string `yaml:"identity"`
	ACL         ACL      `yaml:"acl"`
	ServiceAuth string   `yaml:"service_auth"`
	// ExternalAccounts decides what becomes of a person an external identity source vouches for who has
	// no user here: provision (the default) creates one, existing admits only users linked beforehand.
	ExternalAccounts string `yaml:"external_accounts"`
	Exposure         string `yaml:"exposure"`
}

// Image says where the tenant's images are pushed: <registry>/<name>-api and <registry>/<name>-ui.
type Image struct {
	Registry string `yaml:"registry"`
}

// ModulePath is the tenant's Go module path: module when given, otherwise repository.
func (c Config) ModulePath() string {
	if c.Module != "" {
		return c.Module
	}
	return c.Repository
}

// ACL holds the access-control choices.
type ACL struct {
	ResourceGrants bool `yaml:"resource_grants"`
}

// The values this kit version generates. Known values that are not available yet are refused by name.
var (
	AvailableStores          = []string{"sqlite", "postgres"}
	AvailableIdentitySources = []string{"local", "sso", "ldap"}

	plannedParts   []string
	plannedStores  []string
	plannedSources []string
	// directorySources take roles from directory groups <tenant>-<role>, so a role must be a valid group name.
	directorySources = []string{"sso", "ldap"}
	serviceAuths     = []string{"token"}
	exposures        = []string{"private", "public"}
	// ExternalAccountChoices are identity.ProvisionAccounts and identity.ExistingAccounts; a test holds them equal.
	ExternalAccountChoices = []string{"provision", "existing"}
	tenantName             = regexp.MustCompile(`^[a-z][a-z0-9]*(-[a-z0-9]+)*$`)
	versionPattern         = regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$`)
	// A host and path only: a tag, digest or port would not fit the manifest's repository pattern.
	registryPattern   = regexp.MustCompile(`^[a-z0-9]+([.-][a-z0-9]+)*(/[a-z0-9]+([._-][a-z0-9]+)*)*$`)
	repositoryPattern = regexp.MustCompile(`^[a-z0-9]+([.-][a-z0-9]+)*\.[a-z]{2,}(/[A-Za-z0-9._-]+)+$`)
	modulePattern     = regexp.MustCompile(`^[A-Za-z0-9._~-]+(/[A-Za-z0-9._~-]+)*$`)
)

// maxTenantLength is the edge manifest's limit on a tenant name, and on a role name (its role pattern is tenantName).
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
	} else if problem := edgeNameProblem(c.Name); problem != "" {
		errs = append(errs, errors.New(problem))
	}
	switch {
	case c.Repository == "":
		errs = append(errs, errors.New("repository is required, for example github.com/<owner>/<name>"))
	case !repositoryPattern.MatchString(c.Repository):
		errs = append(errs, fmt.Errorf("repository %q must be a host and path such as github.com/<owner>/<name>", c.Repository))
	}
	if c.Module != "" && !modulePattern.MatchString(c.Module) {
		errs = append(errs, fmt.Errorf("module %q is not a Go module path", c.Module))
	}
	switch {
	case c.Image.Registry == "":
		errs = append(errs, errors.New("image.registry is required, for example ghcr.io/<owner>"))
	case !registryPattern.MatchString(c.Image.Registry):
		errs = append(errs, fmt.Errorf("image.registry %q must be a registry path such as ghcr.io/<owner>, with no tag, digest or port", c.Image.Registry))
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
	if c.ExternalAccounts != "" && !slices.Contains(ExternalAccountChoices, c.ExternalAccounts) {
		errs = append(errs, fmt.Errorf("unknown external_accounts %q; use one of %v", c.ExternalAccounts, ExternalAccountChoices))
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

// hasSource reports whether nodekit.yaml lists the identity source.
func (c Config) hasSource(source string) bool { return slices.Contains(c.Identity, source) }

// hasDirectorySource reports whether a source takes roles from directory groups.
func (c Config) hasDirectorySource() bool {
	return slices.ContainsFunc(c.Identity, func(s string) bool { return slices.Contains(directorySources, s) })
}

// roleProblems names each role the edge platform would refuse as a directory group when a directory source is
// configured: the platform's role pattern is the tenant-name pattern, at most 32 characters.
func (c Config) roleProblems(roles []string) []string {
	var sources []string
	for _, s := range c.Identity {
		if slices.Contains(directorySources, s) {
			sources = append(sources, s)
		}
	}
	var out []string
	for _, r := range roles {
		if len(sources) > 0 && (!tenantName.MatchString(r) || len(r) > maxTenantLength) {
			out = append(out, fmt.Sprintf("%s: role %q cannot be the directory group %s-%s: with %s among identity, a "+
				"role must match %s and be at most %d characters (no _ or .)", RolesFile, r, c.Name, r,
				strings.Join(sources, " and "), tenantName, maxTenantLength))
		}
	}
	return out
}
