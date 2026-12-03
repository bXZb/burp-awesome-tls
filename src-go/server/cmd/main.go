package main

import "C"

import (
	"flag"
	"fmt"
	"log"
	"server"
	"strings"
)

func main() {
	spoofAddr := flag.String("spoof", "", "Spoof proxy address to listen on ([ip:]port)")
	flag.Parse()

	log.Fatalln(server.StartServer(*spoofAddr))
}

//export StartServer
func StartServer(spoofAddr, interceptAddr, burpAddr *C.char) *C.char {
	if err := server.StartServerWithIntercept(
		C.GoString(spoofAddr),
		C.GoString(interceptAddr),
		C.GoString(burpAddr),
	); err != nil {
		return C.CString(err.Error())
	}
	return C.CString("")
}

//export StopServer
func StopServer() *C.char {
	if err := server.StopServer(); err != nil {
		return C.CString(err.Error())
	}
	return C.CString("")
}

//export SmokeTest
func SmokeTest() {
	fmt.Println("smoke test success")
}

//export GetFingerprints
func GetFingerprints() *C.char {
	return C.CString(strings.Join(server.GetFingerprints(), "\n"))
}

//export IsInterceptProxyRunning
func IsInterceptProxyRunning() C.int {
	if server.IsInterceptProxyRunning() {
		return 1
	}
	return 0
}

//export GetInterceptedClientHelloLength
func GetInterceptedClientHelloLength() C.int {
	return C.int(server.InterceptedClientHelloLength())
}

//export GetInterceptedClientHello
func GetInterceptedClientHello() *C.char {
	return C.CString(server.InterceptedClientHello())
}
