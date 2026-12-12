// Command docgen renders the documentation of the root package as one static
// HTML page, using only the standard library.
package main

import (
	"bytes"
	"flag"
	"go/ast"
	"go/doc"
	"go/format"
	"go/parser"
	"go/printer"
	"go/token"
	"html/template"
	"log"
	"os"
	"path/filepath"
	"strings"
)

const importPath = "github.com/muratcanozdemir/cert-checker"

type entry struct {
	ID, Title string
	Decl      string
	Doc       template.HTML
	Examples  []example
}

type example struct{ Code, Output string }

func main() {
	out := flag.String("out", "dist/docs", "output directory")
	src := flag.String("src", ".", "package directory")
	flag.Parse()
	if err := run(*src, *out); err != nil {
		log.Fatal(err)
	}
}

func run(src, out string) error {
	names, err := filepath.Glob(filepath.Join(src, "*.go"))
	if err != nil {
		return err
	}
	fset := token.NewFileSet()
	var files []*ast.File
	for _, name := range names {
		f, err := parser.ParseFile(fset, name, nil, parser.ParseComments)
		if err != nil {
			return err
		}
		files = append(files, f)
	}
	pkg, err := doc.NewFromFiles(fset, files, importPath)
	if err != nil {
		return err
	}

	// go/doc produces the comment HTML and escapes the text itself.
	html := func(text string) template.HTML {
		return template.HTML(pkg.HTML(text)) //nolint:gosec
	}
	code := func(node any) string {
		var b bytes.Buffer
		if err := (&printer.Config{Mode: printer.UseSpaces | printer.TabIndent, Tabwidth: 4}).Fprint(&b, fset, node); err != nil {
			log.Fatal(err)
		}
		return b.String()
	}
	examples := func(list []*doc.Example) (res []example) {
		for _, e := range list {
			body := code(&printer.CommentedNode{Node: e.Code, Comments: e.Comments})
			if _, ok := e.Code.(*ast.BlockStmt); ok {
				body = "func main() " + body
				if b, err := format.Source([]byte(body)); err == nil {
					body = string(b)
				}
			}
			res = append(res, example{strings.TrimSpace(body), e.Output})
		}
		return res
	}

	var entries []entry
	values := func(list []*doc.Value) {
		for _, v := range list {
			entries = append(entries, entry{ID: v.Names[0], Title: strings.Join(v.Names, ", "), Decl: code(v.Decl), Doc: html(v.Doc)})
		}
	}
	funcs := func(list []*doc.Func) {
		for _, f := range list {
			id, title := f.Name, "func "+f.Name
			if f.Recv != "" {
				recv := strings.TrimPrefix(f.Recv, "*")
				id, title = recv+"."+f.Name, "func ("+f.Recv+") "+f.Name
			}
			f.Decl.Body, f.Decl.Doc = nil, nil
			entries = append(entries, entry{ID: id, Title: title, Decl: code(f.Decl), Doc: html(f.Doc), Examples: examples(f.Examples)})
		}
	}
	values(pkg.Consts)
	values(pkg.Vars)
	funcs(pkg.Funcs)
	for _, t := range pkg.Types {
		entries = append(entries, entry{ID: t.Name, Title: "type " + t.Name, Decl: code(t.Decl), Doc: html(t.Doc), Examples: examples(t.Examples)})
		values(t.Consts)
		values(t.Vars)
		funcs(t.Funcs)
		funcs(t.Methods)
	}

	var page bytes.Buffer
	if err := tmpl.Execute(&page, map[string]any{
		"Name": pkg.Name, "Path": importPath, "Doc": html(pkg.Doc), "Entries": entries,
	}); err != nil {
		return err
	}
	if err := os.MkdirAll(out, 0o750); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(out, "index.html"), page.Bytes(), 0o600)
}

var tmpl = template.Must(template.New("page").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{.Name}} - Go package documentation</title>
<style>
:root { color-scheme: light dark; }
body { font: 16px/1.6 system-ui, sans-serif; max-width: 52rem; margin: 0 auto; padding: 1.5rem; }
pre { overflow-x: auto; padding: .8rem 1rem; border: 1px solid #8886; border-radius: 6px; background: #8881; line-height: 1.45; }
code, pre { font-family: ui-monospace, monospace; font-size: .9em; }
h2, h3 { margin-top: 2rem; }
</style>
<!-- Shared look for all project sites, served by muratcanozdemir.github.io. -->
<link rel="stylesheet" href="/theme/v1/godoc.css">
<script src="/theme/v1/bar.js" defer></script>
</head>
<body>
<h1>package {{.Name}}</h1>
<pre>import "{{.Path}}"</pre>
<p><a href="https://{{.Path}}">Source and command-line tool</a></p>
{{.Doc}}
<h2 id="index">Index</h2>
<ul>{{range .Entries}}<li><a href="#{{.ID}}">{{.Title}}</a></li>{{end}}</ul>
{{range .Entries}}
<h3 id="{{.ID}}">{{.Title}}</h3>
<pre>{{.Decl}}</pre>
{{.Doc}}
{{range .Examples}}<h4>Example</h4><pre>{{.Code}}</pre>{{with .Output}}<p>Output:</p><pre>{{.}}</pre>{{end}}{{end}}
{{end}}
</body>
</html>
`))
