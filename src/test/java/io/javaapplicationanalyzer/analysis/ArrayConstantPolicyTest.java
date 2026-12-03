package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.analysis.JavaSourceAnalyzer.Row;
import io.javaapplicationanalyzer.discovery.SourceScanner;
import io.javaapplicationanalyzer.config.Settings;
import io.javaapplicationanalyzer.cli.JaaCli;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;
import java.time.LocalDate;
import java.io.*;

/** 새로운 슬롯 별칭, 지역 상수 및 사용자 규칙의 독립 기대값을 검증한다. */
public final class ArrayConstantPolicyTest {
    private static int checks;
    private static void check(boolean actual,String reason){if(!actual)throw new AssertionError(reason);checks++;}
    private static Set<String> logs(Row row){Set<String> paths=new TreeSet<>();for(JavaSourceAnalyzer.FlowFact f:row.flowFacts)if(f.destination.equals("로그 인자"))paths.add(f.source);return paths;}
    private static boolean risk(Row row,String id){return SecurityRules.findings(row).values().stream().anyMatch(x->x.issueRule.equals(id));}
    private static void write(Path path,String text)throws IOException{Files.write(path,text.getBytes(StandardCharsets.UTF_8));}
    private static String guide(){return "      severity: HIGH\n      reason: 'Use of restricted declaration'\n      impact: 'Review the access boundary'\n      fix: 'Use approved storage'\n      alternative: 'Remove unused access'\n      example: 'Use a dedicated adapter'\n      check: 'Inspect the source declaration'\n";}
    public static void main(String[] args)throws Exception{
        Path temp=Files.createTempDirectory("jaa-array-policy-").toRealPath();
        try{
            Path root=Files.createDirectory(temp.resolve("source")),global=temp.resolve("global.yml");write(global,"schemaVersion: 1\n");
            Map<String,String> opts=Collections.singletonMap("--global-config",global.toString());
            String java="package demo; import org.springframework.web.bind.annotation.*; import org.slf4j.Logger; import javax.net.ssl.SSLContext; import javax.crypto.Cipher; import java.security.MessageDigest; import external.Gateway; "
                +"@RestController class Api { Logger log; Gateway gateway; Fake fake; String reviewField; Unknown unknown; "
                +"@GetMapping(\"/alias\") void alias(@RequestParam String phoneNo){Box a=new Box(); Box[] slots={a};a.setPhone(phoneNo);log.info(slots[0].getPhone());} "
                +"@GetMapping(\"/slot\") void slot(@RequestParam String phoneNo){Box a=new Box();Box[] slots=new Box[2];slots[1]=a;slots[1].setPhone(phoneNo);log.info(a.getPhone());} "
                +"@GetMapping(\"/replace\") void replace(@RequestParam String phoneNo){Box a=new Box();a.setPhone(phoneNo);Box[] slots={a};Box[] alias=slots;Box b=new Box();alias[0]=b;log.info(slots[0].getPhone());} "
                +"@GetMapping(\"/null\") void clear(@RequestParam String phoneNo){Box a=new Box();a.setPhone(phoneNo);Box[] slots={a};slots[0]=null;log.info(slots[0]);} "
                +"@GetMapping(\"/nested\") void nested(@RequestParam String phoneNo){Box a=new Box();Box[][] slots={{a}};a.setPhone(phoneNo);log.info(slots[0][0].getPhone());} "
                +"@GetMapping(\"/independent\") void independent(@RequestParam String phoneNo){Box a=new Box();Box b=new Box();Box[] slots={a,b};b.setPhone(phoneNo);log.info(slots[0].getPhone());} "
                +"@GetMapping(\"/unknown\") void unknown(@RequestParam String phoneNo,@RequestParam int index){Box a=new Box();Box b=new Box();Box[] slots={a,b};a.setPhone(phoneNo);slots[index]=b;log.info(slots[0].getPhone());} "
                +"@GetMapping(\"/escaped\") void escaped(@RequestParam String phoneNo){Box a=new Box();Box[] slots={a};a.setPhone(phoneNo);unknown.change(slots);log.info(a.getPhone());} "
                +"@GetMapping(\"/branch\") void branch(@RequestParam String phoneNo,@RequestParam boolean flag){Box a=new Box();Box b=new Box();Box[] slots={a};a.setPhone(phoneNo);if(flag){slots[0]=b;}log.info(slots[0].getPhone());} "
                +"@GetMapping(\"/scalar\") void scalar(@RequestParam String phoneNo){String[] slots=new String[]{phoneNo};log.info(slots[0]);} "
                +"@GetMapping(\"/unknownValue\") void unknownValue(@RequestParam String phoneNo,@RequestParam String email){String[] slots={phoneNo,email};String[] alias=slots;alias[0]=unknown.result();log.info(slots[0]);log.info(slots[1]);} "
                +"@GetMapping(\"/tls\") void tls()throws Exception{final String protocol=(\"TLS\"+\"v1.1\");SSLContext.getInstance(protocol);} "
                +"@GetMapping(\"/safe\") void safe()throws Exception{String protocol=\"TLSv1.1\";protocol=\"TLSv1.3\";SSLContext.getInstance(protocol);} "
                +"@GetMapping(\"/weak\") void weak()throws Exception{String protocol=\"TLSv1.3\";protocol=\"TLSv1.1\";SSLContext.getInstance(protocol);} "
                +"@GetMapping(\"/dynamic\") void dynamic(boolean flag)throws Exception{String p=\"TLSv1.1\";if(flag)p=\"TLSv1.3\";SSLContext.getInstance(p);} "
                +"@GetMapping(\"/crypto\") void crypto()throws Exception{String a=\"M\"+\"D5\";MessageDigest.getInstance(a);String b=\"AES\";Cipher.getInstance(b);} "
                +"@GetMapping(\"/custom\") void custom(){gateway.send(\"fixed\");} @GetMapping(\"/static\") void staticCall(){Gateway.open();} "
                +"@GetMapping(\"/fake\") void fake(){fake.send(\"fixed\");} @GetMapping(\"/arity\") void arity(){gateway.send();} "
                +"@GetMapping(\"/shadow\") void shadow(Fake gateway){gateway.send(\"fixed\");} } "
                +"class Box {String phone;void setPhone(String v){phone=v;} String getPhone(){return phone;}} class Fake {void send(String value){}} interface Unknown{void change(Box[] slots);String result();}";
            write(root.resolve("Api.java"),java);write(root.resolve("application.properties"),"demo.switch=PRIVATE_TEST_SENTINEL_VALUE\ndemo.safe=other\n");
            String method="    - id: USER_SEND\n      kind: method\n      owner: external.Gateway\n      method: send\n      invocation: INSTANCE\n      arity: 1\n"+guide();
            String stat="    - id: USER_OPEN\n      kind: method\n      owner: external.Gateway\n      method: open\n      invocation: STATIC\n      arity: 0\n"+guide();
            String field="    - id: USER_FIELD\n      kind: field\n      owner: demo.Api\n      field: reviewField\n      type: java.lang.String\n"+guide();
            String conf="    - id: USER_CONFIG\n      kind: config\n      key: demo.switch\n      value: PRIVATE_TEST_SENTINEL_VALUE\n"+guide();
            String config="security:\n  rules:\n"+method+stat+field+conf;
            write(root.resolve("jaa.yml"),config);Settings settings=Settings.load(root,opts);
            check(settings.securityRules.size()==4,"four custom rules loaded");
            JavaSourceAnalyzer.Result result=new JavaSourceAnalyzer(settings).analyze(new SourceScanner().scan(root,settings),null);
            Map<String,Row> rows=new HashMap<>();for(Row row:result.rows)if(row.get("ROW_TYPE").equals("API"))rows.put(row.get("PATH"),row);
            check(rows.size()==21,"all API declarations");
            for(String name:Arrays.asList("alias","slot","nested","branch","scalar"))check(logs(rows.get("/"+name)).equals(Collections.singleton("phoneNo")),name+" actual log source");
            for(String name:Arrays.asList("replace","null","independent","unknown","escaped"))check(logs(rows.get("/"+name)).isEmpty(),name+" no wrong source");
            check(logs(rows.get("/unknownValue")).equals(Collections.singleton("email")),"unknown value clears only the assigned array slot through both aliases");
            check(rows.get("/unknown").get("DIAGNOSTICS").contains("배열 슬롯"),"dynamic slot diagnostic");
            check(risk(rows.get("/tls"),"TLS_LEGACY_PROTOCOL")&&risk(rows.get("/weak"),"TLS_LEGACY_PROTOCOL"),"known local constants");
            check(!risk(rows.get("/safe"),"TLS_LEGACY_PROTOCOL")&&!risk(rows.get("/dynamic"),"TLS_LEGACY_PROTOCOL"),"reassigned and unresolved constants not guessed");
            check(risk(rows.get("/crypto"),"WEAK_DIGEST")&&risk(rows.get("/crypto"),"WEAK_CIPHER"),"same constant domain for digest and cipher");
            check(risk(rows.get("/custom"),"USER_SEND")&&risk(rows.get("/static"),"USER_OPEN"),"exact custom method owners");
            for(String name:Arrays.asList("fake","arity","shadow"))check(!risk(rows.get("/"+name),"USER_SEND"),"custom rule no false connection "+name);
            check(result.rows.stream().anyMatch(x->risk(x,"USER_FIELD")),"field declaration candidate");
            List<Row> configs=new ConfigRiskAnalyzer(settings).analyze(new SourceScanner().scan(root,settings),new ArrayList<>());
            check(configs.stream().anyMatch(x->risk(x,"USER_CONFIG")),"config value match");check(configs.stream().noneMatch(x->x.cells.toString().contains("PRIVATE_TEST_SENTINEL_VALUE")),"custom config value not exposed");
            Row custom=rows.get("/custom");SecurityRules.policy(custom,settings,LocalDate.of(2026,1,1));check(custom.policyDecisions.stream().anyMatch(d->d.active&&!d.confirmed),"user rules remain candidates");
            StringWriter text=new StringWriter();int code=JaaCli.run(new String[]{"--list-rules","-s",root.toString(),"--global-config",global.toString()},new PrintWriter(text,true),new PrintWriter(text,true));check(code==0&&text.toString().contains("USER_SEND")&&!text.toString().contains("PRIVATE_TEST_SENTINEL_VALUE"),"effective catalog CLI");
            write(root.resolve("jaa.yml"),config+"  disabledRules: [USER_SEND]\n");Settings disabled=Settings.load(root,opts);check(!disabled.enabled("USER_SEND"),"custom disabled rule");
            write(global,config+"  lockedRules: [USER_SEND]\n");write(root.resolve("jaa.yml"),"security:\n  rules: []\n");try{Settings.load(root,opts);throw new AssertionError("lock deletion accepted");}catch(Settings.PolicyLockError expected){checks++;}
            write(root.resolve("jaa.yml"),config.replace("method: send","method: other"));try{Settings.load(root,opts);throw new AssertionError("lock redefinition accepted");}catch(Settings.PolicyLockError expected){checks++;}
            write(root.resolve("jaa.yml"),"security:\n  severityOverrides:\n    USER_SEND: LOW\n");try{Settings.load(root,opts);throw new AssertionError("lock downgrade accepted");}catch(Settings.PolicyLockError expected){checks++;}
            write(global,"schemaVersion: 1\n");write(root.resolve("jaa.yml"),config.replace("kind: method","kind: script"));try{Settings.load(root,opts);throw new AssertionError("arbitrary script accepted");}catch(IllegalArgumentException expected){checks++;}
            check(Arrays.equals(Files.readAllBytes(root.resolve("Api.java")),java.getBytes(StandardCharsets.UTF_8)),"target unchanged");
        }finally{try(java.util.stream.Stream<Path> walk=Files.walk(temp)){for(Path p:walk.sorted(Comparator.reverseOrder()).toArray(Path[]::new))Files.deleteIfExists(p);}}
        System.out.println("Array, constant and custom policy checks: "+checks+" passed");
    }
}
