package vault

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// doorCalls are the functions whose answer says whether the room was
// taken (§7.5): what the caller does next depends on it.
var doorCalls = map[string]bool{
	"queueDeposit": true, "tryRevoke": true, "queue": true, "queueReserved": true, "enqueueTaken": true,
	"take": true, "takeReserved": true, "takeEvidence": true, "takeSpare": true, "finInRecordRoom": true,
}

// TestNoIgnoredDoorAnswer (round 6, A3): no code of the vault ignores a
// door's answer: a call to one of doorCalls is never a statement of its
// own, nor assigned to _. Where room is not taken, the caller must not go
// on as if it were (keep a record without its message, set a time, drop
// what it replaces).
func TestNoIgnoredDoorAnswer(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	var parsed []*ast.File
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		src, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		f, err := parser.ParseFile(fset, name, src, 0)
		if err != nil {
			t.Fatal(err)
		}
		parsed = append(parsed, f)
	}
	// A function that returns a door's answer as its own is a door too
	// (sendTo, queueAnswer, ...): to a fixed point.
	doors := map[string]bool{}
	for k := range doorCalls {
		doors[k] = true
	}
	for changed := true; changed; {
		changed = false
		for _, f := range parsed {
			for _, d := range f.Decls {
				fd, ok := d.(*ast.FuncDecl)
				if !ok || fd.Body == nil || doors[fd.Name.Name] || fd.Type.Results == nil || len(fd.Type.Results.List) != 1 {
					continue
				}
				if id, ok := fd.Type.Results.List[0].Type.(*ast.Ident); !ok || id.Name != "bool" {
					continue
				}
				ast.Inspect(fd.Body, func(n ast.Node) bool {
					if _, ok := n.(*ast.FuncLit); ok {
						return false
					}
					r, ok := n.(*ast.ReturnStmt)
					if !ok || len(r.Results) != 1 {
						return true
					}
					if call, ok := r.Results[0].(*ast.CallExpr); ok {
						if sel, ok := call.Fun.(*ast.SelectorExpr); ok && doors[sel.Sel.Name] {
							doors[fd.Name.Name], changed = true, true
						}
					}
					return true
				})
			}
		}
	}
	var found []string
	for _, f := range parsed {
		door := func(e ast.Expr) (string, bool) {
			call, ok := e.(*ast.CallExpr)
			if !ok {
				return "", false
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok || !doors[sel.Sel.Name] {
				return "", false
			}
			return sel.Sel.Name, true
		}
		ast.Inspect(f, func(n ast.Node) bool {
			switch s := n.(type) {
			case *ast.ExprStmt:
				if fn, ok := door(s.X); ok {
					found = append(found, fset.Position(s.Pos()).String()+" "+fn)
				}
			case *ast.GoStmt:
				if fn, ok := door(s.Call); ok {
					found = append(found, fset.Position(s.Pos()).String()+" "+fn)
				}
			case *ast.DeferStmt:
				if fn, ok := door(s.Call); ok {
					found = append(found, fset.Position(s.Pos()).String()+" "+fn)
				}
			case *ast.AssignStmt:
				for i, r := range s.Rhs {
					if fn, ok := door(r); ok && i < len(s.Lhs) {
						if id, ok := s.Lhs[i].(*ast.Ident); ok && id.Name == "_" {
							found = append(found, fset.Position(s.Pos()).String()+" "+fn+" (to _)")
						}
					}
				}
			}
			return true
		})
	}
	sort.Strings(found)
	var names []string
	for k := range doors {
		if !doorCalls[k] {
			names = append(names, k)
		}
	}
	sort.Strings(names)
	t.Logf("doors through a wrapper: %v", names)
	for _, f := range found {
		t.Errorf("a door's answer ignored: %s", f)
	}
}
