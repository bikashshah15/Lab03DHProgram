import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;


public class Lab03DHProgram {
    static final BigInteger G = BigInteger.valueOf(2);

    static final BigInteger P = new BigInteger(
        "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1" +
        "29024E088A67CC74020BBEA63B139B22514A08798E3404DD" +
        "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245" +
        "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED" +
        "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D" +
        "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F" +
        "83655D23DCA3AD961C62F356208552BB9ED529077096966D" +
        "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B" +
        "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9" +
        "DE2BCBF6955817183995497CEA956AE515D2261898FA0510" +
        "15728E5A8AACAA68FFFFFFFFFFFFFFFF"
        ,16);

    static void printingInfo(String label, Object obj){

        String str = String.valueOf(obj);
        if(str.length() > 70){
            int head = 18;
            int tail = 18;
            str = str.substring(0, head) + " .... " + str.substring(str.length()-tail);

        }
        System.out.println(label + ":" + str);
    }
    static String formatHexByte(byte[] inputData){
        if (inputData == null) return "null";
        String str = bytesToHexConverter(inputData);
        int head = 16, tail = 16;
        if(str.length() <= head + tail +5){return str;}
            
        return str.substring(0, head) + "...." + str.substring(str.length()-tail);
    }

    static String formatHexString(String hexString){
        if (hexString == null) return "null";
        String str = hexString.startsWith("0x") || hexString.startsWith("0X") ? hexString.substring(2) :hexString;
        int head = 16, tail = 16;
        if(str.length() <= head + tail +5){return str;}
            
        return str.substring(0, head) + "...." + str.substring(str.length()-tail);
        
    }
    static String formatCalPart(BigInteger bigInteger){
        if(bigInteger == null) return "null";

        String str = bigInteger.toString(10);
        int head = 16, tail = 16;
        if(str.length() <= head + tail +5){return str;}
            
        return str.substring(0, head) + "...." + str.substring(str.length()-tail);
    }
    public static void main(String[] args) {

        E Alice = new E("Alice");
        E Bob = new E("Bob");
        Network network = new Network();

        System.out.println("Using Diffie-Hellman Parameters: ");
        System.out.println("P (Hex): " + P.toString(16));
        System.out.println("G: " + G);
        System.out.println("Bit length of P: " + P.bitLength() + "bits");

        // Scenerio A
        System.out.println("\n" + "=".repeat(60));
        System.out.println("SCENERIO A : BEGIN (SECURE) COMMUNICATION");
        System.out.println("\n" + "=".repeat(60));

        printingInfo("Alice Private key (a)", Alice.privateKey);
        printingInfo("Alice Public key (g^a mod P)", Alice.publicKey);
        printingInfo("Bob Private key (b)", Bob.privateKey);
        printingInfo("Bob Public key (g^a mod P)", Bob.publicKey);

        System.out.println("");
        System.out.println("[Step] Step 1 : Public Key Exchange");
        String alicePublicHexString = Alice.getPublicHex();
        String publicKeyForBob = (String) network.sendObject("Alice",  "Bob", alicePublicHexString);
        System.out.println("Bob received the key: " + formatHexString(publicKeyForBob));

        String bobPublicHexString = Bob.getPublicHex();
        String publicKeyForAlice = (String) network.sendObject("Bob",  "Alice", bobPublicHexString);
        System.out.println("Alice received the key: " + formatHexString(publicKeyForAlice));
      //Object publicKeyForBob = network.sendObject("Alice", "Bob", Alice.getPublicHex());
        //Object publicKeyForAlice = network.sendObject("Bob", "Alice", Alice.getPublicHex());
        System.out.println();

        System.out.println("[Step] Step 2 : Calculating the shared secret");

        BigInteger bobBigIntegerPublInteger = parsingHex(publicKeyForAlice);
        BigInteger aliceBigIntegerPublInteger = parsingHex(publicKeyForBob);

        System.out.println("[Alice Calculation]" + formatCalPart(bobBigIntegerPublInteger) 
        + " ^ " + formatCalPart(Alice.privateKey) + " mod P" );
        Alice.establishSession(publicKeyForAlice);
        System.out.println("Alice Calculated Shared Secret: " + formatCalPart(Alice.S) );

      

        System.out.println("[Bob Calculation]" + formatCalPart(aliceBigIntegerPublInteger) 
        + " ^ " + formatCalPart(Bob.privateKey) + " mod P" );
        Bob.establishSession(publicKeyForBob);
        System.out.println("Bob Calculated Shared Secret: " + formatCalPart(Bob.S) );

        
        if(Alice.S.equals(Bob.S))
            System.out.println("SUCESS: Seceret Matched !!! Secure Channel established.");
        else
            System.out.println("Fail: Seceret not Matched !!! Unable to establish Secure Channel.");
        

        System.out.println();
        System.out.println("[Step] Step 3 : Secure Message Transmission ...");
         
        String message = "Bikash is testing Lab03DHProgram Scenerio A.";
        System.out.println("Alice is sending: " + message);

        byte[] encryptedMessage = encryptMessage(message.getBytes(StandardCharsets.UTF_8),Alice.securePRNG);
        System.out.println("Encrypyted (Hex): " + formatHexByte(encryptedMessage));

        byte[] deliveredMessage = (byte[]) network.sendObject("Alice", "Bob", encryptedMessage);
        byte[] decryptedMessageByte = encryptMessage(deliveredMessage,Bob.securePRNG);
        String decryptedMessage = new String(decryptedMessageByte,StandardCharsets.UTF_8);
        System.out.println("Bob decrypted: " + decryptedMessage);

        if(message.equals(decryptedMessage))
            System.out.println("[SUCESS] Communication Integrity verified. ");
        
        System.out.println("");

         // Scenerio B

         // Creating sperate entity of Alice, Bob and Network fo the Scenerio B

         E Alice2 = new E("Alice");
        E Bob2 = new E("Bob");
        Network network2 = new Network();
        Mallory Mallory = new Mallory();
        network2.mallory = Mallory; // Mallory is active

        System.out.println("\n" + "=".repeat(60));
        System.out.println("SCENERIO B : Malicious (MITM ATTACK)");
        System.out.println("\n" + "=".repeat(60));


        printingInfo("Alice Private key (a)", Alice2.privateKey);
        printingInfo("Alice Public key (g^a mod P)", Alice2.publicKey);
        printingInfo("Bob Private key (b)", Bob2.privateKey);
        printingInfo("Bob Public key (g^a mod P)", Bob2.publicKey);

        System.out.println("");
        System.out.println("[STEP] Step 1: Mallory infiltrates the Network !!");
        System.out.println("[ATTACK] Mallory is now Active on the Network line....");
        System.out.println();

        System.out.println("[STEP] Step 2: Compromised key Exchange");
        System.out.println("Alice sending message to Bob .....");
        String publicKeyForBob2 = (String) network2.sendObject("Alice",  "Bob", Alice2.getPublicHex());
        System.out.println("Bob sending message to Alice .....");
        String publicKeyForAlice2 = (String) network2.sendObject("Bob",  "Alice", Bob2.getPublicHex());


        System.out.println();
        System.out.println("[Step] Step 3 : Calculating the secrets ...");
         BigInteger bobBigIntegerPublIntegerMallory = parsingHex(publicKeyForAlice2);
        BigInteger aliceBigIntegerPublIntegerMallory = parsingHex(publicKeyForBob2);

         System.out.println("[Alice Calculation]" + formatCalPart(bobBigIntegerPublIntegerMallory) 
        + " ^ " + formatCalPart(Alice2.privateKey) + " mod P" );
        Alice2.establishSession(publicKeyForAlice2);
        System.out.println("Alice Calculated Shared Secret: " + formatCalPart(Alice2.S) );

         System.out.println("[Bob Calculation]" + formatCalPart(aliceBigIntegerPublIntegerMallory) 
        + " ^ " + formatCalPart(Bob2.privateKey) + " mod P" );
        Bob2.establishSession(publicKeyForBob2);
        System.out.println("Bob Calculated Shared Secret: " + formatCalPart(Bob2.S) );
        System.out.println("Alice's secret with Mallory: " + formatCalPart(Alice2.S));
        System.out.println("Bob's secret with Mallory: "+ formatCalPart(Bob2.S));
        System.out.println("[ATTACK] NOTE: There is different secret key between Alice and Bob (MTIM Sucessful)");

        System.out.println("");

        System.out.println("[Step] Step 4 : Active Message Interception ...");
        String message2 = "Bikash is testing Lab03DHProgram for Scenerio B.";
        System.out.println("Alice is sending: " + message2);

        
        // System.out.println("Encrypyted (Hex): " + formatHexByte(encryptedMessage));

        //byte[] deliveredMessage2 = (byte[]) network.sendObject("Alice", "Bob", encryptedMessage2);
        System.out.println();

        /*
        byte[] encryptedMessage = encryptMessage(message.getBytes(StandardCharsets.UTF_8),Alice.securePRNG);
        System.out.println("Encrypyted (Hex): " + formatHexByte(encryptedMessage));

        byte[] deliveredMessage = (byte[]) network.sendObject("Alice", "Bob", encryptedMessage);
        byte[] decryptedMessageByte = encryptMessage(deliveredMessage,Bob.securePRNG);
        String decryptedMessage = new String(decryptedMessageByte,StandardCharsets.UTF_8);
        System.out.println("Bob decrypted: " + decryptedMessage);

        */
        byte[] encryptedMessage2 = encryptMessage(message2.getBytes(StandardCharsets.UTF_8),Alice2.securePRNG);
        System.out.println("[ATTACK] Mallory intercepted the message");
        byte[] deliveredMessage2 = (byte[]) network.sendObject("Alice", "Bob", encryptedMessage2);
        byte[] decryptedMessageByte2 = encryptMessage(deliveredMessage2,Bob2.securePRNG);
        String decryptedMessage2 = new String(decryptedMessageByte2,StandardCharsets.UTF_8);
        System.out.println("Mallory decrypted the plaintext: " + decryptedMessage2);
        System.out.println("[ATTACK] Mallory modifying the payload to (Mallory is testing Lab03DHProgram for Scenerio B.)");

   
        System.out.println("");
        System.out.println("[Step] Step 5 : Victim Decryption...");
        String malloryMessage = "Mallory is testing Lab03DHProgram for Scenerio B.";
        byte[] encryptedMessageMallory = encryptMessage(malloryMessage.getBytes(StandardCharsets.UTF_8),Bob2.securePRNG);
        byte[] deliveredMessageMallory = (byte[]) network.sendObject("Alice", "Bob", encryptedMessageMallory);
        System.out.println("Bob decrypted: " + deliveredMessageMallory);
        
        

    }

    // Implementation of stream chipher
    static byte[] encryptMessage(byte[] inputData, SecurePRNG securePRNG){
        byte[] b = securePRNG.generate(inputData.length);
        byte[] result = new byte[inputData.length];
        for(int i = 0; i < inputData.length; i++)
        {
            result[i] = (byte) (inputData[i] ^ b[i]);
        }
        return result;
    }
    static final class Network {
        Mallory mallory = null;
        Object sendObject(String senderName, String recepientName, Object payload){
            // System.out.println( senderName + "received key" + String.valueOf(payload));
            // if mallory is active, calling mallory.intercept function
            if(mallory != null) {
                return mallory.intercept(senderName, recepientName, payload); //have to modify the payload return
            }
            return payload;
        }
        
    }
    static final class Mallory {
        SecurePRNG aliceSecurePRNG = null;
        SecurePRNG bobSecurePRNG = null;

        final BigInteger privateKey;
        final String publicHex;

        Mallory(){
            this.privateKey = E.privateKeyGenerator();
            BigInteger puBigInteger = G.modPow(privateKey, P);
            this.publicHex = "0x" + puBigInteger.toString(16);
        }

        Object intercept(String senderName, String recepientName, Object payload){

            if(payload instanceof String str && (str.startsWith("0x") || str.startsWith("0X"))){
                BigInteger remotePubMallory = parsingHex(str);
                BigInteger otherSharedSecret = remotePubMallory.modPow(privateKey, P);

                if("Alice".equals(recepientName)){
                    System.out.println("[ATTACK] Mallory intercepted Public key destined for Alice !!!");
                        System.out.println("Mallory's shared secret with Bob: " + formatCalPart(otherSharedSecret));
                    System.out.println("[ATTACK] Mallory forwarding Her public key to Alice.....");
                    bobSecurePRNG = new SecurePRNG(otherSharedSecret);
                }
                else if("Bob".equals(recepientName)){
                    System.out.println("[ATTACK] Mallory intercepted Public key destined for Bob !!!");
                    System.out.println("Mallory's shared secret with Bob: " + formatCalPart(otherSharedSecret));
                        System.out.println("[ATTACK] Mallory forwarding Her public key to Bob.....");
                        aliceSecurePRNG = new SecurePRNG(otherSharedSecret);
                }

            }
            return publicHex;
        }

        
    }

    // Entity class for Alice and Bob
    public static final class E {
        
        final BigInteger privateKey;
        final BigInteger publicKey;
        final String name;
        SecurePRNG securePRNG;
        BigInteger S; // shared secret

        E(String name){
            this.privateKey = privateKeyGenerator();
            this.publicKey = G.modPow(privateKey, P); // public key is g^a mod P
            this.name = name;
            this.securePRNG = null;
            this.S = null;
        }

        String getPublicHex(){
            return "0x" + publicKey.toString(16);
        }

        public static BigInteger privateKeyGenerator(){
            SecureRandom rSecureRandom = new SecureRandom();
            BigInteger maxInteger = P.subtract(BigInteger.TWO);
            BigInteger resBigInteger;
            do{
                resBigInteger = new BigInteger(P.bitLength() - 2, rSecureRandom);

            }while (resBigInteger.compareTo(BigInteger.TWO) < 0 || resBigInteger.compareTo(maxInteger)>0);
            return resBigInteger;
        }

        void establishSession(String partnerPublicHex){
            BigInteger partnerPublic = new BigInteger(
                (partnerPublicHex.startsWith("0x") ||partnerPublicHex.startsWith("0X") ? partnerPublicHex.substring(2) : partnerPublicHex ),16);
            this.S = partnerPublic.modPow(privateKey, P);
            this.securePRNG = new SecurePRNG(S);
        }
       
    }
    static BigInteger parsingHex(String hexString){
        if(hexString == null) return null;
        
          String str = hexString.startsWith("0x") || hexString.startsWith("0X") ? hexString.substring(2) :hexString;
            return new BigInteger(str, 16);
    }

    static String prefixHelper(byte[] in, int hexCharacters){
        String helper = bytesToHexConverter(in);
        if(helper.length() > hexCharacters){
            return helper.substring(0, hexCharacters) + "....";
        }
        return helper;
    }
    static String bytesToHexConverter(byte[] in){
        StringBuilder stringBuilder = new StringBuilder(in.length*2);
        for(byte b : in){
            stringBuilder.append(String.format("%02x", b));
        }
        return stringBuilder.toString();
    }

    private static byte[] hash(byte[] seedInteger){     
        try{
                MessageDigest messageDigest = MessageDigest.getInstance("SHA-256");
                return messageDigest.digest(seedInteger);
        } catch(Exception exception){
                throw new RuntimeException(exception);
        }
    }

    static final class SecurePRNG {
        // Internal State
        private byte[] s;

        SecurePRNG(BigInteger seedInteger){
            byte[] b = seedInteger.toByteArray();
            // BigIntegers may contain some leading 0x00, removing it if they are present 
            if(b.length > 1 && b[0] == 0x00)
                Arrays.copyOfRange(b,1,b.length);
            this.s = hash(b);
  
        }

        byte[] generate(int B){
            ByteArrayOutputStream outStream = new ByteArrayOutputStream();
            boolean bool = false;
            while (outStream.size() < B) {
                // Generating keystream block from given current state
                byte[] block = hash(s);
                // Sample output
                if(!bool){
                    System.out.println("[PRNG Generator Step] State: " 
                    + prefixHelper(s, 15) + " Block: " + prefixHelper(block,15));
                    bool = true;
                }
                outStream.write(block,0,Math.min((B-outStream.size()),block.length));

                byte[] concatSBlock = Arrays.copyOf(s,s.length+block.length);
                System.arraycopy(block, 0, concatSBlock, s.length, block.length);
                // For roll back resistance.
                s = hash(concatSBlock);
            }
            return outStream.toByteArray();
        }




    }
}
