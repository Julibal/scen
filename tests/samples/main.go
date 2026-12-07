package main
import (
  "crypto/rand"
  "crypto/rsa"
  "crypto/ecdsa"
)
func main() { k, _ := rsa.GenerateKey(rand.Reader, 2048); _ = k }
