import java.math.BigInteger;

public class PaillierTest {

    public static void main(String[] args) {
        try {
            System.out.println("--- Generating Keys (512 bits) ---");
            // Instantiate Paillier with 512-bit modulus size
            Paillier paillier = new Paillier(512);
            
            // Get public modulus n and n^2 for calculations
            BigInteger n = paillier.getN();
            BigInteger nsquare = paillier.getNsquare();
            BigInteger g = paillier.getG();

            // Define two random messages m1 and m2
            BigInteger m1 = new BigInteger("20");
            BigInteger m2 = new BigInteger("60");

            System.out.println("m1: " + m1);
            System.out.println("m2: " + m2);
            System.out.println("-----------------------------------");

            // --- 1. Test Basic Encryption and Decryption ---
            System.out.println("\n[Test 1] Basic Encryption & Decryption");
            
            BigInteger em1 = paillier.encrypt(m1);
            BigInteger em2 = paillier.encrypt(m2);
            
            BigInteger dm1 = paillier.decrypt(em1);
            BigInteger dm2 = paillier.decrypt(em2);

            System.out.println("Encrypted m1: " + em1.toString().substring(0, 40) + "..."); // Truncated for display
            System.out.println("Decrypted m1: " + dm1);
            System.out.println("Decrypted m2: " + dm2);
            
            if (m1.equals(dm1) && m2.equals(dm2)) {
                System.out.println("RESULT: SUCCESS");
            } else {
                System.out.println("RESULT: FAILED");
            }

            // --- 2. Test Homomorphic Addition (Ciphertext * Ciphertext) ---
            // Property: D( E(m1) * E(m2) mod n^2 ) = m1 + m2 mod n
            System.out.println("\n[Test 2] Homomorphic Addition: D( E(m1) * E(m2) )");
            
            // Multiply ciphertexts modulo n^2
            BigInteger productCiphertexts = em1.multiply(em2).mod(nsquare);
            
            // Decrypt the result
            BigInteger decryptedSum = paillier.decrypt(productCiphertexts);
            
            // Calculate expected sum in plaintext
            BigInteger expectedSum = m1.add(m2).mod(n);

            System.out.println("Decrypted Sum: " + decryptedSum);
            System.out.println("Expected Sum:  " + expectedSum);
            
            if (decryptedSum.equals(expectedSum)) {
                System.out.println("RESULT: SUCCESS");
            } else {
                System.out.println("RESULT: FAILED");
            }

            // --- 3. Test Homomorphic Addition with Constant (Ciphertext * g^constant) ---
            // Property: D( E(m1) * g^m2 mod n^2 ) = m1 + m2 mod n
            System.out.println("\n[Test 3] Homomorphic Addition with Constant: D( E(m1) * g^m2 )");

            // Calculate g^m2 mod n^2
            BigInteger gToM2 = g.modPow(m2, nsquare);
            
            // Multiply E(m1) by g^m2 mod n^2
            BigInteger cipherPlusConstant = em1.multiply(gToM2).mod(nsquare);
            
            BigInteger decryptedPlusConstant = paillier.decrypt(cipherPlusConstant);

            System.out.println("Decrypted (m1 + constant): " + decryptedPlusConstant);
            System.out.println("Expected (m1 + m2):        " + expectedSum);

            if (decryptedPlusConstant.equals(expectedSum)) {
                System.out.println("RESULT: SUCCESS");
            } else {
                System.out.println("RESULT: FAILED");
            }

            // --- 4. Test Homomorphic Multiplication (Ciphertext ^ Plaintext) ---
            // Property: D( E(m1)^m2 mod n^2 ) = m1 * m2 mod n
            System.out.println("\n[Test 4] Homomorphic Multiplication: D( E(m1)^m2 )");

            // Raise ciphertext E(m1) to power of m2 modulo n^2
            BigInteger cipherPowPlaintext = em1.modPow(m2, nsquare);
            
            // Decrypt the result
            BigInteger decryptedProd = paillier.decrypt(cipherPowPlaintext);
            
            // Calculate expected product in plaintext
            BigInteger expectedProd = m1.multiply(m2).mod(n);

            System.out.println("Decrypted Product: " + decryptedProd);
            System.out.println("Expected Product:  " + expectedProd);

            if (decryptedProd.equals(expectedProd)) {
                System.out.println("RESULT: SUCCESS");
            } else {
                System.out.println("RESULT: FAILED");
            }
            
        } catch (Exception e) {
            e.printStackTrace();
        }
    }
}