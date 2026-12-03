package io.javaapplicationanalyzer;

import io.javaapplicationanalyzer.analysis.JavaSourceAnalyzer;
import io.javaapplicationanalyzer.analysis.JavaSourceAnalyzer.Row;
import io.javaapplicationanalyzer.analysis.PrivacyClassifier;
import io.javaapplicationanalyzer.config.Settings;
import io.javaapplicationanalyzer.discovery.SourceScanner;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;

/** 실제 요청 필드, 선언형 정책, 외부 함수 호출 및 정책의 신뢰 경계를 검증한다. */
public final class UserPolicyTest {
    private static int checks;
    private static void check(boolean ok,String label){if(!ok)throw new AssertionError(label);checks++;}
    private static void write(Path path,String text)throws Exception{Files.write(path,text.getBytes(StandardCharsets.UTF_8));}
    private static Map<String,Row> rows(Path root,Settings settings)throws Exception{Map<String,Row> rows=new HashMap<>();for(Row r:new JavaSourceAnalyzer(settings).analyze(new SourceScanner().scan(root,settings),null).rows)if(r.get("ROW_TYPE").equals("API"))rows.put(r.get("PATH"),r);return rows;}
    private static boolean rejected(Path root,Map<String,String> cli,String text)throws Exception{write(root.resolve("jaa.yml"),text);try{Settings.load(root,cli);return false;}catch(IllegalArgumentException expected){return true;}}
    /** 기업의 실제 코드가 없는 합성 입력만 읽으며 어떤 보호 함수도 실행하지 않는다. */
    public static void main(String[] args)throws Exception{
        Path temp=Files.createTempDirectory("jaa-policy").toRealPath();
        try{
            Path root=Files.createDirectory(temp.resolve("source")),global=temp.resolve("global.yml");write(global,"schemaVersion: 1\n");
            Map<String,String> cli=Collections.singletonMap("--global-config",global.toString());
            String privacy="privacy:\n  rules:\n    - id: CREDIT-CUSTOM\n      field: risk_rank\n      type: int\n      context: Api\n      kind: CREDIT\n    - id: CUSTOM-DATA\n      field: corp_code\n      type: String\n      kind: PI\n";
            String rule="    - id: MASK-CUSTOM\n      owner: external.Masker\n      method: protect\n      inputType: String\n      returnType: String\n      state: MASKED\n";
            String staticRule="    - id: ENC-CUSTOM\n      owner: external.CipherUtil\n      method: encode\n      inputType: String\n      returnType: String\n      state: ENCRYPTED\n      invocation: static\n";
            String localRule="    - id: LOCAL\n      owner: demo.LocalMasker\n      method: protect\n      inputType: String\n      returnType: String\n      state: MASKED\n";
            String config=privacy+"  transforms:\n"+rule+staticRule+localRule;
            write(root.resolve("jaa.yml"),config);
            String code="package demo; import org.springframework.web.bind.annotation.*; import external.Masker; import external.CipherUtil; import org.slf4j.Logger; "
                +"@RestController class Api {Masker masker; LocalMasker local; Logger logger; Holder external; "
                +"@GetMapping(\"/custom\") int a(@RequestParam(\"risk_rank\") int rank){return rank;} "
                +"@GetMapping(\"/type\") String b(@RequestParam String risk_rank){return risk_rank;} "
                +"@GetMapping(\"/substring\") int c(@RequestParam int riskRankEnabled){return riskRankEnabled;} "
                +"@PostMapping(\"/body\") Payload body(@RequestBody Payload p){return p;} "
                +"@GetMapping(\"/mask\") String mask(@RequestParam String phone){String out=masker.protect(phone);logger.info(out);return out;} "
                +"@GetMapping(\"/static\") String enc(@RequestParam String phone){return CipherUtil.encode(phone);} "
                +"@GetMapping(\"/other\") String other(@RequestParam String phone){return local.protect(phone);} "
                +"@GetMapping(\"/badType\") String bad(@RequestParam int creditScore){return masker.protect(creditScore);} "
                +"@GetMapping(\"/badArity\") String arity(@RequestParam String phone){return masker.protect(phone,phone);} "
                +"@GetMapping(\"/fixed\") String fixed(){return masker.protect(\"synthetic\");} "
                +"@GetMapping(\"/chain\") String chain(@RequestParam String phone){return external.CipherUtil.encode(phone);} "
                +"@GetMapping(\"/shadow\") String shadow(@RequestParam String phone){LocalMasker masker=local;return masker.protect(phone);} } "
                +"@RestController class Other { @GetMapping(\"/context\") int a(@RequestParam int risk_rank){return risk_rank;} } "
                +"class Holder { LocalCipher CipherUtil; } class LocalCipher { String encode(String value){return value;} } class Payload {public String corp_code;} class LocalMasker { String protect(String value){return value;} }";
            write(root.resolve("Api.java"),code);
            Settings settings=Settings.load(root,cli);Map<String,Row> r=rows(root,settings);
            check(settings.privacyRules.size()==2&&settings.transforms.size()==3,"valid config");
            check(r.size()==13,"routes preserved");
            check(r.get("/custom").get("REQ_CREDIT").equals("Y")&&r.get("/custom").get("RES_CREDIT").equals("Y"),"actual alias and response");
            check(r.get("/custom").get("REQ_PI").equals("Y")&&r.get("/custom").get("CLASS_REASON").contains("USER-POLICY-CREDIT-CUSTOM"),"credit implies PI with policy evidence");
            check(r.get("/type").get("REQ_CREDIT").equals("U"),"type mismatch");
            check(r.get("/substring").get("REQ_CREDIT").equals("U"),"no substring");
            check(r.get("/context").get("REQ_CREDIT").equals("U"),"context mismatch");
            check(r.get("/body").get("REQ_PI").equals("Y")&&r.get("/body").get("RES_PI").equals("Y"),"custom DTO both directions");
            check(r.get("/mask").get("TRANSFORMS").contains("USER-POLICY-MASK-CUSTOM")&&r.get("/mask").get("TRANSFORMS").contains("기대 MASKED"),"declared masking model");
            check(r.get("/mask").get("OTHER_SINKS").contains("UNKNOWN / USER-POLICY-MASK-CUSTOM")&&r.get("/mask").get("RESPONSE").contains("UNKNOWN / USER-POLICY-MASK-CUSTOM"),"destination retains policy and unknown state");
            check(r.get("/mask").get("RES_PI").equals("U")&&r.get("/mask").get("ISSUES").contains("PRIVACY_LOG"),"unverified mask does not suppress risk");
            check(r.get("/static").get("TRANSFORMS").contains("USER-POLICY-ENC-CUSTOM")&&r.get("/static").get("RESPONSE").contains("UNKNOWN"),"explicit imported static method");
            check(r.get("/other").get("TRANSFORMS").isEmpty()&&r.get("/other").get("RES_PI").equals("Y"),"actual identity implementation overrides registered expectation");
            check(r.get("/shadow").get("TRANSFORMS").isEmpty()&&r.get("/shadow").get("RES_PI").equals("Y"),"shadowing receiver type");
            check(r.get("/badType").get("TRANSFORMS").isEmpty(),"wrong input type");
            check(r.get("/badArity").get("TRANSFORMS").isEmpty(),"wrong arity");
            check(r.get("/fixed").get("TRANSFORMS").isEmpty(),"no source origin");
            check(r.get("/chain").get("TRANSFORMS").isEmpty(),"field chain is not a static package name");
            check(settings.summary().contains("사용자 분류=2")&&settings.summary().contains("사용자 보호 모델=3"),"effective policy count");
            check(rejected(root,cli,config+rule),"duplicate policy ID");
            check(rejected(root,cli,privacy+"  transforms:\n"+rule+rule.replace("MASK-CUSTOM","MASK-DUP")),"duplicate transform signature");
            check(rejected(root,cli,config.replace("risk_rank","risk.*")),"no regex/wildcard");
            check(rejected(root,cli,config.replace("kind: CREDIT","kind: UNKNOWN")),"bad classification kind");
            check(rejected(root,cli,config.replace("state: MASKED","state: SAFE")),"no invented safe state");
            check(rejected(root,cli,config.replace("external.Masker","Masker")),"fully qualified owner required");
            check(rejected(root,cli,config.replace("inputType: String","inputType: Object")),"unsupported input type");
            check(rejected(root,cli,config.replace("invocation: static","invocation: unknown")),"invalid invocation");
            check(rejected(root,cli,config.replace("field: risk_rank","field: risk_rank\n      script: forbidden")),"unknown executable key rejected");
            // 정책 리스트는 상위 설정에서 교체하며 이전 내장 분류는 사라지지 않는다.
            write(global,config);write(root.resolve("jaa.yml"),"privacy:\n  rules: []\n  transforms: []\n");Settings clear=Settings.load(root,cli);
            check(clear.privacyRules.isEmpty()&&clear.transforms.isEmpty(),"overlay list replacement");
            check(PrivacyClassifier.classify("creditScore","creditScore","int","","Api",clear).stream().anyMatch(x->x.kind.equals("CREDIT")&&x.status.equals("Y")),"built-in policy retained");
            System.out.println("User policy checks: "+checks+" passed");
        }finally{try(java.util.stream.Stream<Path> walk=Files.walk(temp)){for(Path p:walk.sorted(Comparator.reverseOrder()).toArray(Path[]::new))Files.deleteIfExists(p);}}
    }
}
