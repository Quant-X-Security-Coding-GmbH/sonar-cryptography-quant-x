import java.security.KeyPair;
import javax.crypto.SecretKey;
import org.springframework.security.crypto.encrypt.AesBytesEncryptor;
import org.springframework.security.crypto.encrypt.AesCbcBytesEncryptor;
import org.springframework.security.crypto.encrypt.AesGcmBytesEncryptor;
import org.springframework.security.crypto.encrypt.BouncyCastleAesCbcBytesEncryptor;
import org.springframework.security.crypto.encrypt.BouncyCastleAesGcmBytesEncryptor;
import org.springframework.security.crypto.encrypt.Encryptors;
import org.springframework.security.crypto.encrypt.RsaAlgorithm;
import org.springframework.security.crypto.encrypt.RsaRawEncryptor;
import org.springframework.security.crypto.encrypt.RsaSecretEncryptor;
import org.springframework.security.crypto.keygen.KeyGenerators;

public class SpringEncryptorsTestFile {

    void encryptors(String password, String salt) {
        Encryptors.stronger(password, salt); // Noncompliant {{(AuthenticatedEncryption) AES-256-GCM}}
        Encryptors.standard(password, salt); // Noncompliant {{(BlockCipher) AES-256-CBC-PKCS5}}
        Encryptors.text(password, salt); // Noncompliant {{(BlockCipher) AES-256-CBC-PKCS5}}
    }

    void aes(String password, String salt, SecretKey key) {
        new AesBytesEncryptor(password, salt); // Noncompliant {{(BlockCipher) AES-256-CBC-PKCS5}}
        new AesBytesEncryptor(password, salt, KeyGenerators.secureRandom(16), AesBytesEncryptor.CipherAlgorithm.GCM); // Noncompliant {{(AuthenticatedEncryption) AES-256-GCM}}
        new AesBytesEncryptor(key, KeyGenerators.secureRandom(12), AesBytesEncryptor.CipherAlgorithm.GCM); // Noncompliant {{(AuthenticatedEncryption) AES-GCM}}
        AesGcmBytesEncryptor.withPassword(password, salt); // Noncompliant {{(AuthenticatedEncryption) AES-256-GCM}}
        AesCbcBytesEncryptor.withSecretKey(key); // Noncompliant {{(BlockCipher) AES-CBC-PKCS5}}
        new BouncyCastleAesGcmBytesEncryptor(password, salt); // Noncompliant {{(AuthenticatedEncryption) AES-256-GCM}}
        new BouncyCastleAesCbcBytesEncryptor(password, salt); // Noncompliant {{(BlockCipher) AES-256-CBC-PKCS7}}
    }

    void rsa(KeyPair keyPair, RsaAlgorithm algorithm) {
        new RsaRawEncryptor(keyPair); // Noncompliant {{(PublicKeyEncryption) RSA}}
        new RsaRawEncryptor(RsaAlgorithm.OAEP); // Noncompliant {{(PublicKeyEncryption) RSA-OAEP}}
        new RsaSecretEncryptor(keyPair, RsaAlgorithm.OAEP, "salt", true); // Noncompliant {{(PublicKeyEncryption) RSA-OAEP}}
        new RsaSecretEncryptor(keyPair, algorithm); // Noncompliant {{(PublicKeyEncryption) RSA}}
    }
}
