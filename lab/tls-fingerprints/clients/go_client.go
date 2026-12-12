// One HTTPS GET with Go's net/http default client. Usage: go run go_client.go <url>. Prints one JSON line.
package main

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"runtime"
)

func main() {
	resp, err := http.Get(os.Args[1])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	fmt.Printf("{\"go\": \"%s\", \"tls_library\": \"Go crypto/tls %s\"}\n", runtime.Version(), runtime.Version())
}
