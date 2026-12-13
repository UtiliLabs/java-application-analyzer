package io.javaapplicationanalyzer;

import io.javaapplicationanalyzer.analysis.JavaSourceAnalyzer;
import io.javaapplicationanalyzer.analysis.JavaSourceAnalyzer.Row;
import io.javaapplicationanalyzer.discovery.SourceScanner;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;

/** 표준 암호 호출의 실제 지역 초기화 모드, 고정 키·IV와 오탐 경계를 검증한다. */
public final class CryptoEvidenceTest {
    private static int checks;
    private static void check(boolean condition,String label){if(!condition)throw new AssertionError(label);checks++;}
    /** 대상 소스를 실행하거나 키 값을 읽지 않고 선언과 데이터 흐름을 대조한다. */
    public static void main(String[] args)throws Exception{
        Path root=Files.createTempDirectory("jaa-crypto-evidence").toRealPath();
        try{
            String code="package fixture; import org.springframework.web.bind.annotation.*; import javax.crypto.Cipher; import javax.crypto.spec.*; import java.security.Key; "
                +"@RestController class Api { Key key; Cipher field; "
                +"@GetMapping(\"/encrypt\") byte[] encrypt(@RequestParam String phone)throws Exception{Cipher c=Cipher.getInstance(\"AES/GCM/NoPadding\");c.init(Cipher.ENCRYPT_MODE,key);return c.doFinal(phone.getBytes());} "
                +"@GetMapping(\"/decrypt\") byte[] decrypt(@RequestParam String phone)throws Exception{Cipher c=Cipher.getInstance(\"AES/GCM/NoPadding\");c.init(Cipher.DECRYPT_MODE,key);return c.doFinal(phone.getBytes());} "
                +"@GetMapping(\"/field\") byte[] field(@RequestParam String phone)throws Exception{field.init(Cipher.ENCRYPT_MODE,key);return field.doFinal(phone.getBytes());} "
                +"@GetMapping(\"/alias\") byte[] alias(@RequestParam String phone)throws Exception{Cipher c=Cipher.getInstance(\"AES/GCM/NoPadding\");Cipher alias=c;alias.init(Cipher.ENCRYPT_MODE,key);return c.doFinal(phone.getBytes());} "
                +"@GetMapping(\"/branch\") byte[] branch(@RequestParam String phone,@RequestParam boolean flag)throws Exception{Cipher c=Cipher.getInstance(\"AES/GCM/NoPadding\");if(flag)c.init(Cipher.ENCRYPT_MODE,key);else c.init(Cipher.DECRYPT_MODE,key);return c.doFinal(phone.getBytes());} "
                +"@GetMapping(\"/reinit\") byte[] reinit(@RequestParam String phone)throws Exception{Cipher c=Cipher.getInstance(\"AES/GCM/NoPadding\");c.init(Cipher.ENCRYPT_MODE,key);c.init(Cipher.DECRYPT_MODE,key);return c.doFinal(phone.getBytes());} "
                +"@GetMapping(\"/fixed\") void fixed(){new SecretKeySpec(\"SYNTHETIC_TEST_KEY_NEVER_EXPORT\".getBytes(),\"AES\");new IvParameterSpec(new byte[16]);new GCMParameterSpec(128,new byte[]{1,2,(byte)-3});} "
                +"@GetMapping(\"/reuse\") void nonce() throws Exception {SecretKeySpec k=new SecretKeySpec(new byte[16],\"AES\"); "
                +"GCMParameterSpec iv=new GCMParameterSpec(128,new byte[12]); Cipher c=Cipher.getInstance(\"AES/GCM/NoPadding\"); "
                +"c.init(Cipher.ENCRYPT_MODE,k,iv); c.init(Cipher.ENCRYPT_MODE,k,iv); } "
                +"@GetMapping(\"/cbc\") void cbc(Key k) throws Exception {IvParameterSpec iv=new IvParameterSpec(new byte[16]); "
                +"Cipher c=Cipher.getInstance(\"AES/CBC/PKCS5Padding\"); c.init(Cipher.ENCRYPT_MODE,k,iv); } "
                +"@GetMapping(\"/decrypt-iv\") void decryptIv(Key k) throws Exception {IvParameterSpec iv=new IvParameterSpec(new byte[16]); "
                +"Cipher c=Cipher.getInstance(\"AES/CBC/PKCS5Padding\"); c.init(Cipher.DECRYPT_MODE,k,iv); } "
                +"@GetMapping(\"/external\") void external(@RequestParam byte[] material){new SecretKeySpec(material,\"AES\");new IvParameterSpec(material);new GCMParameterSpec(128,material);} "
                +"@GetMapping(\"/shadow\") void shadow(){new Other.SecretKeySpec(new byte[16],\"AES\");} } "
                +"class Other {static class SecretKeySpec {SecretKeySpec(byte[] value,String algorithm){}}}";
            Files.write(root.resolve("Api.java"),code.getBytes(StandardCharsets.UTF_8));
            JavaSourceAnalyzer.Result result=new JavaSourceAnalyzer().analyze(new SourceScanner().scan(root),null);
            Map<String,Row> rows=new HashMap<>();for(Row row:result.rows)if(row.get("ROW_TYPE").equals("API"))rows.put(row.get("PATH"),row);
            check(result.failed==0&&rows.size()==12,"fixture parsed");
            check(rows.get("/encrypt").get("TRANSFORMS").contains("ENCRYPTED")&&rows.get("/encrypt").get("RES_PI").equals("Y"),"local encrypt mode and retained category");
            check(rows.get("/decrypt").get("TRANSFORMS").contains("DECRYPTED")&&rows.get("/decrypt").get("RES_PI").equals("Y"),"local decrypt mode and retained category");
            check(rows.get("/field").get("TRANSFORMS").contains("UNKNOWN")&&!rows.get("/field").get("TRANSFORMS").contains("ENCRYPTED"),"untracked field initialization remains unresolved");
            check(rows.get("/alias").get("TRANSFORMS").contains("ENCRYPTED"),"alias shares the initialized cipher slot");
            check(rows.get("/branch").flowFacts.stream().anyMatch(flow->flow.protection.equals("ENCRYPTED")&&flow.condition.contains("TRUE"))
                    &&rows.get("/branch").flowFacts.stream().anyMatch(flow->flow.protection.equals("DECRYPTED")&&flow.condition.contains("FALSE")),
                    "different initialization modes survive on separate execution branches");
            check(rows.get("/reinit").get("TRANSFORMS").contains("DECRYPTED")&&!rows.get("/reinit").get("TRANSFORMS").contains("ENCRYPTED"),"last direct init");
            check(rows.get("/fixed").items("ISSUES").stream().filter(x->x.contains("CRYPTO_FIXED_KEY")).count()==1,"fixed key candidate");
            check(rows.get("/fixed").items("ISSUES").stream().filter(x->x.contains("CRYPTO_FIXED_IV")).count()==2,"fixed IV and GCM nonce candidates");
            check(!rows.get("/fixed").get("STANDARDS").contains("CWE-329"),"unknown encryption purpose does not imply CBC");
            check(rows.get("/reuse").get("STANDARDS").contains("CWE-323")&&!rows.get("/reuse").get("STANDARDS").contains("CWE-329"),"same known key and nonce in GCM encryption declarations");
            check(rows.get("/cbc").get("STANDARDS").contains("CWE-329")&&!rows.get("/decrypt-iv").get("ISSUES").contains("CRYPTO_FIXED_IV"),"CBC encryption and decryption are distinct");
            check(!rows.get("/fixed").cells.toString().contains("SYNTHETIC_TEST_KEY_NEVER_EXPORT"),"actual key not exported");
            check(!rows.get("/external").get("ISSUES").contains("CRYPTO_FIXED"),"external key not assumed fixed");
            check(!rows.get("/shadow").get("ISSUES").contains("CRYPTO_FIXED"),"user defined class not standard crypto");
            check(!rows.get("/encrypt").get("RES_CLEAR").equals("Y")&&rows.get("/decrypt").get("RES_CLEAR").equals("Y"),
                    "known decryption output is a plaintext delivery candidate and encryption is not");
            check(rows.get("/field").get("RES_CLEAR").equals("U")&&rows.get("/branch").get("RES_CLEAR").equals("Y"),
                    "a proven decrypt branch is reported and an unresolved field stays unknown");
            String encoding="package fixture; import org.springframework.web.bind.annotation.*; import java.util.Base64;"
                    +"import java.nio.charset.StandardCharsets; import static java.nio.charset.StandardCharsets.UTF_8; import org.slf4j.Logger;"
                    +"@RestController class Api {Logger logger;"
                    +"@GetMapping(\"/default\") String plain(@RequestParam String phone){String v=Base64.getEncoder().encodeToString(phone.getBytes());logger.info(v);return v;}"
                    +"@GetMapping(\"/charset\") String charset(@RequestParam String phone){String v=Base64.getEncoder().encodeToString(phone.getBytes(StandardCharsets.UTF_8));logger.info(v);return v;}"
                    +"@GetMapping(\"/imported\") String imported(@RequestParam String phone){String v=Base64.getEncoder().encodeToString(phone.getBytes(UTF_8));logger.info(v);return v;}"
                    +"@GetMapping(\"/name\") String named(@RequestParam String phone)throws Exception{String v=Base64.getEncoder().encodeToString(phone.getBytes(\"UTF-8\"));logger.info(v);return v;}}";
            Files.write(root.resolve("Api.java"),encoding.getBytes(StandardCharsets.UTF_8));
            result=new JavaSourceAnalyzer().analyze(new SourceScanner().scan(root),null);
            rows.clear();for(Row row:result.rows)if(row.get("ROW_TYPE").equals("API"))rows.put(row.get("PATH"),row);
            for(String path:Arrays.asList("/default","/charset","/imported","/name")){
                Row row=rows.get(path);
                check(row.get("LOG_PRIV").equals("Y")&&row.get("RES_PI").equals("Y")&&row.get("TRANSFORMS").contains("ENCODED")
                        &&!row.get("TRANSFORMS").contains("ENCRYPTED"),"charset overload retains the same origin "+path);
            }
            System.out.println("Crypto evidence checks: "+checks+" passed");
        }finally{try(java.util.stream.Stream<Path> walk=Files.walk(root)){for(Path p:walk.sorted(Comparator.reverseOrder()).toArray(Path[]::new))Files.deleteIfExists(p);}}
    }
}
