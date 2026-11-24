//go:build parity

package parity

import (
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// setting is one configuration variable with the names that set it.
type setting struct {
	Model    string   `json:"model"`
	Field    string   `json:"field"`
	Names    []string `json:"names"`
	Required bool     `json:"required"`
	Default  *string  `json:"default"`
	Choices  []string `json:"choices"`
	Ge       *float64 `json:"ge"`
	Gt       *float64 `json:"gt"`
}

// intendedSettings lists settings differences that are by design, keyed by
// "<NAME>/<aspect>".
var intendedSettings = map[string]string{
	"METRICS_PORT/bound": "dex-idp-manager rejects a negative port as a configuration error (exit 2); dexus-vault accepted it and then failed to listen (exit 1)",
}

// pythonSettings introspects dexus-vault's pydantic settings models inside
// its image, where they are installed.
func pythonSettings(t *testing.T) []setting {
	t.Helper()
	script, err := os.Open("settings.py")
	if err != nil {
		t.Fatal(err)
	}
	defer script.Close()
	cmd := exec.Command("docker", "run", "-i", "--rm", "--network", "none", "--entrypoint", "python", pyImage, "-")
	cmd.Stdin = script
	cmd.Stderr = os.Stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("introspecting %s: %v", pyImage, err)
	}
	var settings []setting
	if err := json.Unmarshal(out, &settings); err != nil {
		t.Fatal(err)
	}
	return settings
}

// goSettings reads the variable names from the reader calls in
// internal/config/config.go: r.str(NAME, default, aliases...),
// r.required(NAME), r.choice(NAME, default, override, allowed...),
// r.integer(NAME, default, minimum, override), r.seconds(NAME, default,
// positive), r.boolean(NAME, default, override), r.tlsVerify(NAME),
// r.proxies(NAME) and r.lookup(NAME) for a required value checked by hand.
func goSettings(t *testing.T) []setting {
	t.Helper()
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "../../internal/config/config.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	lit := func(e ast.Expr) string {
		switch v := e.(type) {
		case *ast.BasicLit:
			if v.Kind == token.STRING {
				s, _ := strconv.Unquote(v.Value)
				return s
			}
			f, _ := strconv.ParseFloat(v.Value, 64)
			return fmt.Sprint(f)
		case *ast.Ident:
			return v.Name // true, false, nil
		}
		return "?"
	}
	number := func(e ast.Expr) *float64 {
		f, err := strconv.ParseFloat(lit(e), 64)
		if err != nil {
			return nil
		}
		return &f
	}
	str := func(s string) *string { return &s }
	zero := 0.0

	var settings []setting
	ast.Inspect(file, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		if recv, ok := sel.X.(*ast.Ident); !ok || recv.Name != "r" || len(call.Args) == 0 {
			return true
		}
		if b, ok := call.Args[0].(*ast.BasicLit); !ok || b.Kind != token.STRING {
			return true
		}
		s := setting{Model: "config.go", Field: sel.Sel.Name, Names: []string{lit(call.Args[0])}}
		args := call.Args
		switch sel.Sel.Name {
		case "str":
			s.Default = str(lit(args[1]))
			for _, a := range args[2:] {
				s.Names = append(s.Names, lit(a))
			}
		case "required":
			s.Required = true
		case "lookup": // SSM_PATH, checked by hand in loadSSM
			s.Required = true
		case "choice":
			s.Default = str(lit(args[1]))
			for _, a := range args[3:] {
				s.Choices = append(s.Choices, lit(a))
			}
		case "integer":
			f := number(args[1])
			s.Default = str(fmt.Sprint(*f))
			s.Ge = number(args[2])
		case "seconds":
			f := number(args[1])
			s.Default = str(fmt.Sprint(*f))
			if lit(args[2]) == "true" {
				s.Gt = &zero
			} else {
				s.Ge = &zero
			}
		case "boolean":
			s.Default = str(lit(args[1]))
		case "tlsVerify":
			s.Default = str("true")
		case "proxies":
			s.Default = str("")
		default:
			return true
		}
		settings = append(settings, s)
		return true
	})
	if len(settings) < 40 {
		t.Fatalf("found only %d settings in config.go, the reader calls changed shape", len(settings))
	}
	return settings
}

func normalizeDefault(d *string) string {
	if d == nil {
		return "<required>"
	}
	if f, err := strconv.ParseFloat(*d, 64); err == nil {
		return fmt.Sprint(f)
	}
	return *d
}

func bound(s setting) string {
	switch {
	case s.Gt != nil:
		return fmt.Sprintf("> %v", *s.Gt)
	case s.Ge != nil:
		return fmt.Sprintf(">= %v", *s.Ge)
	}
	return "none"
}

// TestSettingsParity compares every variable name, alias, requirement,
// default, allowed value and lower bound of the two configurations.
func TestSettingsParity(t *testing.T) {
	py, gov := pythonSettings(t), goSettings(t)
	byName := map[string]setting{}
	for _, s := range gov {
		for _, n := range s.Names {
			byName[n] = s
		}
	}
	seen := map[string]bool{}
	var lines []string
	differ := func(key, message string) {
		lines = append(lines, checkSetting(t, key, message))
	}
	for _, p := range py {
		var g setting
		var found bool
		for _, n := range p.Names {
			if g, found = byName[n]; found {
				break
			}
		}
		name := p.Names[0]
		if !found {
			differ(name+"/missing", fmt.Sprintf("%s (%s.%s) is not read by dex-idp-manager", strings.Join(p.Names, ", "), p.Model, p.Field))
			continue
		}
		for _, n := range g.Names {
			seen[n] = true
		}
		pn, gn := sortedCopy(p.Names), sortedCopy(g.Names)
		if !reflect.DeepEqual(pn, gn) {
			differ(name+"/names", fmt.Sprintf("%s names: dexus-vault %v, dex-idp-manager %v", name, pn, gn))
		}
		if p.Required != g.Required {
			differ(name+"/required", fmt.Sprintf("%s required: dexus-vault %v, dex-idp-manager %v", name, p.Required, g.Required))
		}
		if !p.Required {
			if dp, dg := normalizeDefault(p.Default), normalizeDefault(g.Default); dp != dg {
				differ(name+"/default", fmt.Sprintf("%s default: dexus-vault %q, dex-idp-manager %q", name, dp, dg))
			}
		}
		if p.Choices != nil || g.Choices != nil {
			if cp, cg := sortedCopy(p.Choices), sortedCopy(g.Choices); !reflect.DeepEqual(cp, cg) {
				differ(name+"/choices", fmt.Sprintf("%s choices: dexus-vault %v, dex-idp-manager %v", name, cp, cg))
			}
		}
		if bp, bg := bound(p), bound(g); bp != bg {
			differ(name+"/bound", fmt.Sprintf("%s lower bound: dexus-vault %s, dex-idp-manager %s", name, bp, bg))
		}
	}
	for _, g := range gov {
		if !seen[g.Names[0]] {
			differ(g.Names[0]+"/extra", fmt.Sprintf("%s is read only by dex-idp-manager", strings.Join(g.Names, ", ")))
		}
	}
	t.Logf("%d dexus-vault settings, %d dex-idp-manager settings, %d differences\n    %s", len(py), len(gov), len(lines), strings.Join(lines, "\n    "))
}

func checkSetting(t *testing.T, key, message string) string {
	t.Helper()
	if reason, ok := intendedSettings[key]; ok {
		return "intended " + message + "\n      why: " + reason
	}
	t.Errorf("%s", message)
	return "FAIL " + message
}

func sortedCopy(s []string) []string {
	if s == nil {
		return nil
	}
	out := append([]string(nil), s...)
	sort.Strings(out)
	return out
}

var flagPattern = regexp.MustCompile(`(?:^|[\s,])--?([a-z][a-z-]*)`)

// helpFlags are the options listed by --help, without dashes.
func helpFlags(t *testing.T, image string) []string {
	t.Helper()
	out, _ := exec.Command("docker", "run", "--rm", "--network", "none", image, "--help").CombinedOutput()
	flags := map[string]bool{}
	for _, line := range strings.Split(string(out), "\n") {
		trimmed := strings.TrimSpace(line)
		if !strings.HasPrefix(trimmed, "-") {
			continue
		}
		for _, m := range flagPattern.FindAllStringSubmatch(trimmed, -1) {
			if m[1] != "h" && m[1] != "help" {
				flags[m[1]] = true
			}
		}
	}
	list := make([]string, 0, len(flags))
	for f := range flags {
		list = append(list, f)
	}
	sort.Strings(list)
	return list
}

// TestFlagsParity compares the command line options.
func TestFlagsParity(t *testing.T) {
	py, gov := helpFlags(t, pyImage), helpFlags(t, goImage)
	if len(py) == 0 || len(gov) == 0 {
		t.Fatalf("no options parsed from --help: dexus-vault %v, dex-idp-manager %v", py, gov)
	}
	if !reflect.DeepEqual(py, gov) {
		t.Errorf("command line options differ:\n    dexus-vault:     %v\n    dex-idp-manager: %v", py, gov)
	}
	t.Logf("options: %v", gov)
}
