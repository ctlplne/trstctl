//go:build tinygo

// SPDX-License-Identifier: BUSL-1.1

// Command module is an example connector module. It installs a certificate on a
// target with a small HTTPS API:
//
//	GET  <endpoint>/status                 the target answers
//	PUT  <endpoint>/certificates/<name>    install certificate and key
//	GET  <endpoint>/certificates/<name>    read back what is installed
//
// The module never holds the token or the private key: it names them, and the
// relay adds them to the request.
//
// Build it with TinyGo:
//
//	tinygo build -o example-appliance.wasm -target=wasm-unknown -buildmode=c-shared -no-debug .
package main

import (
	"encoding/json"
	"strings"
	"unsafe"
)

//go:wasmimport env input_read
func inputRead(name unsafe.Pointer, nameLen uint32, out unsafe.Pointer, outCap uint32, outLen unsafe.Pointer) uint32

//go:wasmimport env cap_http
func capHTTP(request unsafe.Pointer, requestLen uint32, out unsafe.Pointer, outCap uint32, outLen unsafe.Pointer) uint32

// Return codes of the entry points. 0 is success; readback answers 0 to 3.
const (
	ok            = 0
	noConfig      = 10
	refusedByHost = 11
	refusedByPeer = 12
)

const (
	serving  = 0
	diverged = 1
	absent   = 2
)

type config struct {
	Endpoint string `json:"endpoint"`
	Name     string `json:"certificate_name"`
}

type response struct {
	Status int    `json:"status"`
	Body   string `json:"body"`
}

func input(name string) []byte {
	out := make([]byte, 64<<10)
	var n uint32
	if inputRead(unsafe.Pointer(unsafe.StringData(name)), uint32(len(name)),
		unsafe.Pointer(&out[0]), uint32(len(out)), unsafe.Pointer(&n)) != 0 {
		return nil
	}
	return out[:n]
}

func send(request map[string]any) (response, int32) {
	raw, err := json.Marshal(request)
	if err != nil {
		return response{}, noConfig
	}
	out := make([]byte, 64<<10)
	var n uint32
	if capHTTP(unsafe.Pointer(&raw[0]), uint32(len(raw)), unsafe.Pointer(&out[0]), uint32(len(out)), unsafe.Pointer(&n)) != 0 {
		return response{}, refusedByHost
	}
	var answer response
	if json.Unmarshal(out[:n], &answer) != nil {
		return response{}, refusedByPeer
	}
	return answer, ok
}

func target() (config, bool) {
	var c config
	if json.Unmarshal(input("target_config"), &c) != nil || c.Endpoint == "" || c.Name == "" {
		return config{}, false
	}
	c.Endpoint = strings.TrimSuffix(c.Endpoint, "/")
	return c, true
}

// call sends one request with the target's token added by the relay.
func call(method, url string, body map[string]any) (response, int32) {
	request := map[string]any{"method": method, "url": url, "auth": "bearer"}
	if body != nil {
		request["headers"] = map[string]string{"Content-Type": "application/json"}
		request["json"] = body
	}
	return send(request)
}

//go:wasmexport deploy
func deploy() int32 {
	c, found := target()
	if !found {
		return noConfig
	}
	answer, code := call("PUT", c.Endpoint+"/certificates/"+c.Name, map[string]any{
		"fingerprint": string(input("fingerprint")),
		"certificate": string(input("certificate_pem")),
		"private_key": map[string]string{"$input": "private_key_pem"},
	})
	if code != ok {
		return code
	}
	if answer.Status != 200 {
		return refusedByPeer
	}
	return ok
}

//go:wasmexport test
func test() int32 {
	c, found := target()
	if !found {
		return noConfig
	}
	answer, code := call("GET", c.Endpoint+"/status", nil)
	if code != ok {
		return code
	}
	if answer.Status != 200 {
		return refusedByPeer
	}
	return ok
}

//go:wasmexport readback
func readback() int32 {
	c, found := target()
	if !found {
		return noConfig
	}
	answer, code := call("GET", c.Endpoint+"/certificates/"+c.Name, nil)
	switch {
	case code != ok:
		return code
	case answer.Status == 404:
		return absent
	case answer.Status != 200:
		return refusedByPeer
	case strings.Contains(answer.Body, string(input("fingerprint"))):
		return serving
	}
	return diverged
}

func main() {}
