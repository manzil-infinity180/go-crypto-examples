package ecdsaexample

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"log"
	"os"
	"reflect"
)

// sobyte.net/post/2022-08/go-ecdsa/
// https://aws.amazon.com/blogs/security/how-to-verify-aws-kms-signatures-in-decoupled-architectures-at-scale/
// https://asecuritysite.com/golang/ecdsa_rs2 ***
// https://www.cryptologie.net/posts/signature-forgeries-in-golang-ecdsa-library/
// https://www.example-code.com/golang/ecdsa_sign_data.asp
// https://philippemoneda.hashnode.dev/ecdsa-asymmetric-signature-example-in-golang
// Golang ECDSA (Elliptic Curve Digital Signature Algorithm) example, generate Private/Public key pairs, verify and test

/*
$ openssl ecparam -genkey -name prime256v1 -noout -out priv_key_ecdsa.pem
$ openssl ec -in priv_key_ecdsa.pem -pubout -out pub_key_ecdsa.pem
*/
func Certificate_based_signature_ECDSA() string {
	// Create your payload
	payload := []byte("hello, world!")
	msgHashSum := sha256.Sum256(payload)
	// read private key
	privateKeyBytes, err := os.ReadFile("./priv_key_ecdsa.pem")
	if err != nil {
		log.Fatal(fmt.Errorf("failed to load private key: %s", err))
	}
	// Decode the key into a "block"
	privateKeyBlock, _ := pem.Decode(privateKeyBytes)
	if privateKeyBlock == nil || privateKeyBlock.Type != "EC PRIVATE KEY" {
		log.Fatal(fmt.Errorf("failed to decode PEM block containing private key"))
	}
	// Parse the private key from the block
	// privateKey, err := x509.ParsePKCS8PrivateKey(privateKeyBlock.Bytes)
	privateKey, err := x509.ParseECPrivateKey(privateKeyBlock.Bytes)
	if err != nil {
		log.Fatal(fmt.Errorf("failed to parse private key type: %s", err))
	}
	// Check the type of the key
	// if _, ok := privateKey.(*rsa.PrivateKey); !ok {
	// 	log.Fatal(fmt.Errorf("invalid key type: %s", reflect.TypeOf(privateKey)))
	// }

	// privateKey is already of type *ecdsa.PrivateKey, so no need to assert its type
	// Sign the hash with the client's private key using PSS
	// signatureRaw, err := rsa.SignPSS(rand.Reader, privateKey.(*rsa.PrivateKey), crypto.SHA256, msgHashSum[:], nil)
	signatureRaw, err := ecdsa.SignASN1(rand.Reader, privateKey, msgHashSum[:])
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
	publicKeyBytes, err := os.ReadFile("./pub_key_ecdsa.pem")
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
	if _, ok := publicKey.(*ecdsa.PublicKey); !ok {
		log.Fatal(fmt.Errorf("invalid ECDSA key type: %s", reflect.TypeOf(publicKey)))
	}
	// publicKey = pk.(*ecdsa.PublicKey)
	// Decode the signature from base64
	signatureDecoded, err := base64.StdEncoding.DecodeString(string(signature))
	if err != nil {
		log.Fatal(fmt.Errorf("decode signature: %s", err))
	}
	// verify
	// err = rsa.VerifyPSS(publicKey.(*rsa.PublicKey), crypto.SHA256, msgHashSum[:], signatureDecoded, nil)
	istrue := ecdsa.VerifyASN1(publicKey.(*ecdsa.PublicKey), msgHashSum[:], signatureDecoded)
	if istrue {
		fmt.Print("Verified Successfully")
	}

}
