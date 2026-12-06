package main

import (
	"github.com/bjornaer/kyberpunk/bindings/go/kem"
	"github.com/bjornaer/kyberpunk/bindings/go/sig"
)

func main() {
	kem.GenerateKeypair()
	kem.GenerateKeypairMLKEM1024()
	sig.GenerateKeypairMLDSA87()
}
