public class SpringKeyGeneratorsTestFile {

    void spring() {
        org.springframework.security.crypto.keygen.KeyGenerators.secureRandom(); // Noncompliant {{(PseudorandomNumberGenerator) PRNG}}
        org.springframework.security.crypto.keygen.KeyGenerators.string(); // Noncompliant {{(PseudorandomNumberGenerator) PRNG}}
        new org.springframework.security.crypto.keygen.Base64StringKeyGenerator(32); // Noncompliant {{(PseudorandomNumberGenerator) PRNG}}
    }

    /* The user's own class with Spring's simple name. */
    static class KeyGenerators {
        static Object secureRandom() {
            return null;
        }
    }

    void notSpring() {
        KeyGenerators.secureRandom();
    }
}
