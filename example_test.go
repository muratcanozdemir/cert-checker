package certchecker_test

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"log"
	"os"

	certchecker "github.com/muratcanozdemir/cert-checker"
)

func ExampleChecker_Check() {
	var checker certchecker.Checker
	report := checker.Check(context.Background(), "example.com:443")
	if report.Error != "" {
		log.Fatal(report.Error)
	}
	fmt.Println(report.Verdict)
}

func ExampleEvaluate() {
	data, err := os.ReadFile("fullchain.pem") // leaf first
	if err != nil {
		log.Fatal(err)
	}
	var chain []*x509.Certificate
	for block, rest := pem.Decode(data); block != nil; block, rest = pem.Decode(rest) {
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			log.Fatal(err)
		}
		chain = append(chain, cert)
	}
	result := certchecker.Evaluate(chain, certchecker.Options{DNSName: "example.com"})
	fmt.Println(result.Verdict, result.Reason)
}

func ExampleWorse() {
	fmt.Println(certchecker.Worse(certchecker.NotAffected, certchecker.Review))
	// Output: REVIEW
}

func ExampleSplitTarget() {
	host, port, err := certchecker.SplitTarget("example.com")
	fmt.Println(host, port, err)
	// Output: example.com 443 <nil>
}
