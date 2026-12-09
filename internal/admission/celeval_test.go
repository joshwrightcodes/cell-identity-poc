package admission

import (
	"fmt"
	"regexp"
	"testing"

	"cel.dev/cel-go/cel"
	"cel.dev/cel-go/ext"
)

// request is one admission request for the CEL evaluator of the tests.
type request struct {
	op, user, ns, name, kind, resource string
	groups                             []string
	object, old                        map[string]any
}

func (r request) vars() map[string]any {
	info := map[string]any{"username": r.user, "groups": toAnyList(r.groups)}
	req := map[string]any{
		"operation": r.op, "userInfo": info, "namespace": r.ns, "name": r.name,
		"kind": map[string]any{"kind": r.kind}, "resource": map[string]any{"resource": r.resource},
	}
	out := map[string]any{"request": req, "object": map[string]any{}, "oldObject": map[string]any{}}
	if r.object != nil {
		out["object"] = r.object
	}
	if r.old != nil {
		out["oldObject"] = r.old
	}
	return out
}

func toAnyList(in []string) []any {
	out := make([]any, len(in))
	for i, s := range in {
		out[i] = s
	}
	return out
}

var variableRef = regexp.MustCompile(`variables\.([A-Za-z0-9_]+)`)

// inlineVariables replaces each reference to a variable by the parenthesised expression of the variable, so that the
// evaluation is as lazy as the one of the API server.
func inlineVariables(t *testing.T, p testPolicy, expr string) string {
	t.Helper()
	defs := map[string]string{}
	for _, v := range p.Spec.Variables {
		defs[v.Name] = v.Expression
	}
	for range 20 {
		changed := false
		expr = variableRef.ReplaceAllStringFunc(expr, func(m string) string {
			name := variableRef.FindStringSubmatch(m)[1]
			def, ok := defs[name]
			if !ok {
				t.Fatalf("expression uses the unknown variable %s", name)
			}
			changed = true
			return "(" + def + ")"
		})
		if !changed {
			return expr
		}
	}
	t.Fatalf("variables nest too deep in %s", expr)
	return ""
}

func celEnv(t *testing.T) *cel.Env {
	t.Helper()
	env, err := cel.NewEnv(
		cel.Variable("request", cel.DynType),
		cel.Variable("object", cel.DynType),
		cel.Variable("oldObject", cel.DynType),
		ext.Strings(),
	)
	if err != nil {
		t.Fatal(err)
	}
	return env
}

func evalBool(t *testing.T, env *cel.Env, expr string, vars map[string]any) (bool, error) {
	t.Helper()
	ast, iss := env.Compile(expr)
	if iss.Err() != nil {
		t.Fatalf("CEL does not compile: %v\n%s", iss.Err(), expr)
	}
	prg, err := env.Program(ast)
	if err != nil {
		t.Fatal(err)
	}
	out, _, err := prg.Eval(vars)
	if err != nil {
		return false, err
	}
	b, ok := out.Value().(bool)
	if !ok {
		t.Fatalf("expression is not a bool: %v", out)
	}
	return b, nil
}

// evaluate applies the match conditions and the validations of the policy to the request. It returns whether
// the policy matches, and the messages of the validations that refuse. A CEL error refuses, as failurePolicy Fail does.
func (p testPolicy) evaluate(t *testing.T, r request) (bool, []string) {
	t.Helper()
	env := celEnv(t)
	vars := r.vars()
	for _, m := range p.Spec.MatchConditions {
		ok, err := evalBool(t, env, inlineVariables(t, p, m.Expression), vars)
		if err != nil {
			return true, []string{fmt.Sprintf("match condition %s: %v", m.Name, err)}
		}
		if !ok {
			return false, nil
		}
	}
	var refused []string
	for _, v := range p.Spec.Validations {
		ok, err := evalBool(t, env, inlineVariables(t, p, v.Expression), vars)
		if err != nil {
			refused = append(refused, v.Message+" (error: "+err.Error()+")")
			continue
		}
		if !ok {
			refused = append(refused, v.Message)
		}
	}
	return true, refused
}
