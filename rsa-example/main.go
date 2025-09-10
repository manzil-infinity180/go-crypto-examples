package rsaexample

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"log"
	"os"
	"reflect"
)

/*

$ openssl genrsa -out private.pem 2048
$ openssl rsa -in private.pem -output PEM -pubout -out public.pem
*/

// DOCS: https://www.sohamkamani.com/golang/rsa-encryption/
func Encryption_Decryption(message string) {
	// generating key pair
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	publicKey := privateKey.PublicKey
	if len(message) == 0 {
		message = "Hello LAADOOO"
	}
	// encryption - with the public key
	encryptedBytes, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, &publicKey, []byte(message), nil)
	if err != nil {
		panic(err)
	}

	fmt.Println("encrypted bytes: ", encryptedBytes)

	// Decryption - you need to decrypt using the correct private key
	decryptedBytes, err := privateKey.Decrypt(nil, encryptedBytes, &rsa.OAEPOptions{Hash: crypto.SHA256})
	if err != nil {
		panic(err)
	}

	// We get back the original information in the form of bytes, which we
	// the cast to a string and print
	fmt.Println("decrypted message: ", string(decryptedBytes))
}

/*
RSA keys are also used for signing and verification. Signing is different from encryption,
in that it enables you to assert authenticity, rather than confidentiality.

What this means is that instead of masking the contents of the original message (like what was done in encryption),
a piece of data is generated from the message, called the “signature”.
*/

func Signing_And_Verification() {
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	publicKey := privateKey.PublicKey

	msg := []byte("verifiable message")
	msgHash := sha256.New()
	_, err = msgHash.Write(msg)
	if err != nil {
		panic(err)
	}
	msgHashSum := msgHash.Sum(nil)
	signature, err := rsa.SignPSS(rand.Reader, privateKey, crypto.SHA256, msgHashSum, nil)
	if err != nil {
		panic(err)
	}
	err = rsa.VerifyPSS(&publicKey, crypto.SHA256, msgHashSum, signature, nil)
	if err != nil {
		fmt.Println("could not verify signature: ", err)
		panic(err)
	}
	// If we don't get any error from the `VerifyPSS` method, that means our
	// signature is valid
	fmt.Println("signature verified")
}

// DOCS: https://medium.com/@kirkmorales/simple-certificate-based-signature-in-go-with-verification-90cb0122aa1e
// Simple certificate-based signature in Go (with verification)
func Certificate_based_signature() string {
	// Create your payload
	payload := []byte("hello, world!")
	msgHashSum := sha256.Sum256(payload)
	// read private key
	privateKeyBytes, err := os.ReadFile("./private.pem")
	if err != nil {
		log.Fatal(fmt.Errorf("failed to load private key: %s", err))
	}
	// Decode the key into a "block"
	privateKeyBlock, _ := pem.Decode(privateKeyBytes)
	if privateKeyBlock == nil || privateKeyBlock.Type != "PRIVATE KEY" {
		log.Fatal(fmt.Errorf("failed to decode PEM block containing private key"))
	}
	// Parse the private key from the block
	privateKey, err := x509.ParsePKCS8PrivateKey(privateKeyBlock.Bytes)
	if err != nil {
		log.Fatal(fmt.Errorf("failed to parse private key type: %s", err))
	}
	// Check the type of the key
	if _, ok := privateKey.(*rsa.PrivateKey); !ok {
		log.Fatal(fmt.Errorf("invalid key type: %s", reflect.TypeOf(privateKey)))
	}
	// Sign the hash with the client's private key using PSS
	signatureRaw, err := rsa.SignPSS(rand.Reader, privateKey.(*rsa.PrivateKey), crypto.SHA256, msgHashSum[:], nil)
	if err != nil {
		log.Fatal(fmt.Errorf("signing error: %s", err))
	}
	// Encode the signature to base64 for easy transport
	signature := base64.StdEncoding.EncodeToString(signatureRaw)
	fmt.Printf("Signature: %s\n", signature)
	return signature
}
func Certificate_based_signature_verification(signature string) {
	// signature := "b0sJT9YpTyn/wBvH0/2I3XelaYeZdI8A7wTQYUuOhrknbOxPjSPI3gi2QlRcMFLdhTXCS2DbW+XuMCVWq/1NMdD60kEEtyYeEFd9DcMK6QE4IvZHoxexRYmlMwPIFOy7pD4seym4ayMUZx4dzBAIHLd/T7FBh0MKNo0kDovnjHs9EXvkzfLJiHHaZVve+cLO90PABt+W1y3OP3J7OEvdRD31C7b9UJV6Kki2xr5n0TwLwAFCYERXwxfaohoi0eZPfVUDif49uVkZsbYoI6/qrrggYrsk7uhTNmNTTW7h4W0NFnhfWb6PnMvCr5xRh4iOOnHh6v8EqOr0bL7JPYkJAw=="
	// Create the payload you want to verify (this should be constructed the same way as it is when signed)
	payload := []byte("hello, world!")

	// hash
	msgHashSum := sha256.Sum256(payload)
	publicKeyBytes, err := os.ReadFile("./public.pem")
	if err != nil {
		log.Fatal(fmt.Errorf("failed to load public key: %s", err))
	}
	// Decode the public key into a "block"
	publicBlock, _ := pem.Decode(publicKeyBytes)
	if publicBlock == nil || publicBlock.Type != "PUBLIC KEY" {
		log.Fatal(fmt.Errorf("failed to decode PEM block containing public key"))
	}
	publicKey, err := x509.ParsePKIXPublicKey(publicBlock.Bytes)
	if err != nil {
		log.Fatal(fmt.Errorf("parse cert: %s", err))
	}
	if _, ok := publicKey.(*rsa.PublicKey); !ok {
		log.Fatal(fmt.Errorf("invalid key type: %s", reflect.TypeOf(publicKey)))
	}
	// Decode the signature from base64
	signatureDecoded, err := base64.StdEncoding.DecodeString(string(signature))
	if err != nil {
		log.Fatal(fmt.Errorf("decode signature: %s", err))
	}
	// verify
	err = rsa.VerifyPSS(publicKey.(*rsa.PublicKey), crypto.SHA256, msgHashSum[:], signatureDecoded, nil)
	if err != nil {
		log.Fatal(fmt.Errorf("invalid signature: %s", err))
	}

	fmt.Printf("Signature valid!\n")
}
