import java.security.*;
class Crypto {
  void run() throws Exception {
    KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
    kpg.initialize(3072);
    Signature s = Signature.getInstance("SHA256withECDSA");
    KeyPairGenerator mk = KeyPairGenerator.getInstance("ML-KEM");
  }
}
