package main

import (
	"fmt"

	ecdsaexample "github.com/manzil-infinity180/crypto-go-learning/ecdsa-example"
	rsaexample "github.com/manzil-infinity180/crypto-go-learning/rsa-example"
)

func main() {
	rsaexample.Encryption_Decryption("Hello Rahul , please forgive me")
	rsaexample.Signing_And_Verification()
	signature := rsaexample.Certificate_based_signature()
	rsaexample.Certificate_based_signature_verification(signature)

	fmt.Print("---- ECDSA ---- \n")
	ecdsa_sig := ecdsaexample.Certificate_based_signature_ECDSA()
	ecdsaexample.Certificate_based_signature_verification(ecdsa_sig)
}
