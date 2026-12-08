import java.security.SecureRandom;
import java.util.Map;
import org.springframework.security.crypto.argon2.Argon2PasswordEncoder;
import org.springframework.security.crypto.bcrypt.BCrypt;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.factory.PasswordEncoderFactories;
import org.springframework.security.crypto.password.DelegatingPasswordEncoder;
import org.springframework.security.crypto.password.LdapShaPasswordEncoder;
import org.springframework.security.crypto.password.Md4PasswordEncoder;
import org.springframework.security.crypto.password.MessageDigestPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.crypto.password.Pbkdf2PasswordEncoder;
import org.springframework.security.crypto.password.StandardPasswordEncoder;
import org.springframework.security.crypto.scrypt.SCryptPasswordEncoder;

public class SpringPasswordEncodersTestFile {

    void bcrypt(int strength, Map<String, PasswordEncoder> encoders) {
        new BCryptPasswordEncoder(); // Noncompliant {{(PasswordBasedKeyDerivationFunction) bcrypt-10}}
        new BCryptPasswordEncoder(12); // Noncompliant {{(PasswordBasedKeyDerivationFunction) bcrypt-12}}
        new BCryptPasswordEncoder(BCryptPasswordEncoder.BCryptVersion.$2B, 14, new SecureRandom()); // Noncompliant {{(PasswordBasedKeyDerivationFunction) bcrypt-14}}
        new BCryptPasswordEncoder(strength); // Noncompliant {{(PasswordBasedKeyDerivationFunction) bcrypt}}
        BCrypt.gensalt(); // Noncompliant {{(PasswordBasedKeyDerivationFunction) bcrypt-10}}
        BCrypt.gensalt(13); // Noncompliant {{(PasswordBasedKeyDerivationFunction) bcrypt-13}}
        BCrypt.hashpw("pw", "salt"); // Noncompliant {{(PasswordBasedKeyDerivationFunction) bcrypt}}
        PasswordEncoderFactories.createDelegatingPasswordEncoder(); // Noncompliant {{(PasswordBasedKeyDerivationFunction) bcrypt-10}}
        new DelegatingPasswordEncoder("argon2@SpringSecurity_v5_8", encoders); // Noncompliant {{(PasswordBasedKeyDerivationFunction) Argon2id-16384-2-1-16}}
        new DelegatingPasswordEncoder("noop", encoders);
    }

    void argon2() {
        new Argon2PasswordEncoder(16, 32, 1, 65536, 3); // Noncompliant {{(PasswordBasedKeyDerivationFunction) Argon2id-65536-3-1-16}}
        Argon2PasswordEncoder.defaultsForSpringSecurity_v5_2(); // Noncompliant {{(PasswordBasedKeyDerivationFunction) Argon2id-4096-3-1-16}}
        Argon2PasswordEncoder.defaultsForSpringSecurity_v5_8(); // Noncompliant {{(PasswordBasedKeyDerivationFunction) Argon2id-16384-2-1-16}}
    }

    void scrypt() {
        new SCryptPasswordEncoder(65536, 8, 1, 32, 16); // Noncompliant {{(PasswordBasedKeyDerivationFunction) scrypt}}
        SCryptPasswordEncoder.defaultsForSpringSecurity_v4_1(); // Noncompliant {{(PasswordBasedKeyDerivationFunction) scrypt}}
    }

    void pbkdf2() {
        new Pbkdf2PasswordEncoder("secret", 16, 310000, Pbkdf2PasswordEncoder.SecretKeyFactoryAlgorithm.PBKDF2WithHmacSHA512); // Noncompliant {{(PasswordBasedKeyDerivationFunction) PBKDF2-HMAC-SHA-512}}
        new Pbkdf2PasswordEncoder("secret", 16, 310000, 256); // Noncompliant {{(PasswordBasedKeyDerivationFunction) PBKDF2-HMAC-SHA-256}}
        Pbkdf2PasswordEncoder.defaultsForSpringSecurity_v5_8(); // Noncompliant {{(PasswordBasedKeyDerivationFunction) PBKDF2-HMAC-SHA-256}}
    }

    @SuppressWarnings("deprecation")
    void digests() {
        new StandardPasswordEncoder("secret"); // Noncompliant {{(MessageDigest) SHA-256}}
        new MessageDigestPasswordEncoder("MD5"); // Noncompliant {{(MessageDigest) MD5}}
        new LdapShaPasswordEncoder(); // Noncompliant {{(MessageDigest) SHA-1}}
        new Md4PasswordEncoder(); // Noncompliant {{(MessageDigest) MD4}}
    }

    /* A class of the user's own with a Spring simple name is not Spring. */
    static class Pbkdf2PasswordEncoder2 {
        Pbkdf2PasswordEncoder2(String secret, int salt, int iterations, int width) {}
    }

    void notSpring(String id, Map<String, PasswordEncoder> encoders) {
        new Pbkdf2PasswordEncoder2("secret", 16, 310000, 256);
        new DelegatingPasswordEncoder(id, encoders); // the id is not a constant: which encoder is unknown
    }
}
