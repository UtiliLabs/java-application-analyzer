package io.javaapplicationanalyzer;

import io.javaapplicationanalyzer.analysis.*;
import io.javaapplicationanalyzer.analysis.JavaSourceAnalyzer.Row;
import io.javaapplicationanalyzer.config.Settings;
import io.javaapplicationanalyzer.discovery.SourceScanner;
import io.javaapplicationanalyzer.cli.JaaCli;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;
import java.time.LocalDate;

/** 보호정보의 실제 요청·응답 선언, 방향별 분류 및 정책 경계 독립 회귀 검사. */
public final class PrivacyPolicyTest {
    private static int checks;
    /** 정답을 고정하여 오탐·미탐 또는 판단 방향의 회귀를 실패로 처리한다. */
    private static void check(boolean value,String name){checks++;if(!value)throw new AssertionError(name);}
    private static Row route(JavaSourceAnalyzer.Result result,String path){return result.rows.stream().filter(r->path.equals(r.get("PATH"))).findFirst().orElseThrow(()->new AssertionError(path));}
    private static void write(Path p,String value)throws IOException{Files.write(p,value.getBytes(StandardCharsets.UTF_8));}
    private static boolean classified(String name,String type,String desc,String context,String kind,String status){return PrivacyClassifier.classify(name,name,type,desc,context,Collections.emptyMap()).stream().anyMatch(x->x.kind.equals(kind)&&x.status.equals(status));}
    /** 이름 일부 일치가 아닌 정확한 필드와 명시 타입 및 문맥을 검증한다. */
    public static void main(String[] args)throws Exception{
        check(classified("creditScore","int","","Member","CREDIT","Y"),"credit score");
        check(classified("CREDIT_SCORE","Integer","","Customer","PI","Y"),"credit overlaps PI");
        check(classified("customer.account_no","String","","Dto","CREDIT","Y"),"nested account");
        check(classified("accountNo","String","","Dto","CREDIT","U"),"account ambiguous");
        check(classified("creditScore","int","법인 신용점수","Company","CREDIT","U"),"company not personal credit");
        check(!classified("creditScoreEnabled","boolean","","Member","CREDIT","Y"),"flag not score");
        check(!classified("emailTemplate","String","","Member","PI","Y"),"email template not email");
        check(classified("email","List<String>","","Member","PI","Y"),"email list");
        check(classified("phone","long","","Member","PI","Y"),"numeric phone");
        check(classified("phone","boolean","","Member","PI","U"),"incompatible type");
        check(!classified("name","String","","Dto","PI","Y"),"generic name unknown");
        check(!classified("id","long","","Dto","PI","Y"),"generic id unknown");
        check(classified("x","String","신용점수","Dto","CREDIT","Y"),"description exact");
        check(!classified("x","String","신용점수 사용 안 함","Dto","CREDIT","Y"),"negation not exact description");
        check(classified("x","String","[민감정보] 진료기록","Dto","SENSITIVE","Y"),"explicit category");
        check(classified("birthDate","java.time.LocalDate","","Member","PI","Y"),"date type");
        check(classified("rrn","String","","Member","UNIQUE","Y"),"unique identifier");
        check(classified("Authorization","String","","Dto","AUTH","Y"),"header authentication");
        check(PrivacyClassifier.knownNeutral("pageSize","int"),"technical pagination");
        check(!PrivacyClassifier.knownNeutral("pageSize","String"),"type boundary");
        check(PrivacyClassifier.classify("CRDT_SCR","CRDT_SCR","int","","Member",Collections.singletonMap("CRDT_SCR","신용점수")).stream().anyMatch(x->x.kind.equals("CREDIT")&&x.status.equals("Y")),"custom dictionary");
        // 축약 필드명은 개인 문맥·타입이 맞는 경우에만 분류한다.
        check(classified("CRDT_SCR","int","","Customer","CREDIT","Y"),"financial abbreviation");
        check(classified("CRDT_SCR","int","","Dto","CREDIT","U"),"abbreviation context unknown");
        check(classified("LOAN_AMT","BigDecimal","","Company","CREDIT","U"),"corporate loan not personal");
        check(classified("CUST_TEL_NO","String","","Customer","PI","Y"),"customer phone abbreviation");
        check(!classified("CRDT_SCR_ENABLED","boolean","","Customer","CREDIT","Y"),"abbreviation flag false positive");
        check(classified("ACCT_BAL","boolean","","Member","CREDIT","U"),"abbreviation incompatible type");
        Path temp=Files.createTempDirectory("jaa-privacy-policy-");try{
            Path root=Files.createDirectory(temp.resolve("src"));Path global=temp.resolve("global.yml");Settings.template(global);
            String source="package sample; import org.springframework.web.bind.annotation.*; import com.fasterxml.jackson.annotation.JsonProperty; import io.swagger.v3.oas.annotations.media.Schema; import java.security.MessageDigest;\n"+
                "@RestController class MemberController {\n"+
                "@GetMapping(\"/alias\") int alias(@RequestParam(\"credit_score\") int value){int copied=value;return copied;}\n"+
                "@PostMapping(\"/dto\") MemberData dto(@RequestBody MemberData req){return req;}\n"+
                "@GetMapping(\"/page\") int page(@RequestParam int pageSize){return pageSize;}\n"+
                "@GetMapping(\"/unknown\") int unknown(@RequestParam int id){return id;}\n"+
                "@GetMapping(\"/badtype\") boolean badtype(@RequestParam boolean creditScore){return creditScore;}\n"+
                "@GetMapping(\"/unbound\") String unbound(String password){return null;}\n"+
                "@GetMapping(\"/weak\") void weak(){MessageDigest.getInstance(\"MD5\");}\n"+
                "@GetMapping(\"/strong\") void strong(){MessageDigest.getInstance(\"SHA-256\");}\n"+
                "} class MemberData { @JsonProperty(value=\"credit_score\",access=JsonProperty.Access.READ_ONLY) int score; @JsonProperty(access=JsonProperty.Access.WRITE_ONLY) String password; @Schema(description=\"전화번호\") public String tel; public String creditScoreEnabled; }";
            write(root.resolve("Controller.java"),source);
            Map<String,String> opts=new HashMap<>();opts.put("--global-config",global.toString());Settings settings=Settings.load(root,opts);
            check(settings.output.formats.contains("openapi"),"template parses");
            JavaSourceAnalyzer.Result r=new JavaSourceAnalyzer(settings).analyze(new SourceScanner().scan(root,settings),null);
            Row alias=route(r,"/alias"),dto=route(r,"/dto"),page=route(r,"/page"),unknown=route(r,"/unknown"),badtype=route(r,"/badtype"),unbound=route(r,"/unbound");
            check(alias.get("REQ_CREDIT").equals("Y")&&alias.get("RES_CREDIT").equals("Y"),"wire alias request and return");
            check(alias.get("CLASS_REASON").contains("credit_score"),"real wire name evidence");
            check(dto.get("REQ_CREDIT").equals("U")&&dto.get("RES_CREDIT").equals("Y"),"read only direction");
            check(dto.get("REQ_AUTH").equals("Y")&&dto.get("RES_AUTH").equals("U"),"write only direction");
            check(dto.requestStructure==null&&dto.get("POSTMAN_ID").isEmpty(),"credential-bearing body requires manual input");
            check(dto.get("REQ_PI").equals("Y")&&dto.get("RES_PI").equals("Y"),"description both directions");
            check(!dto.get("REQ_BODY").contains("credit_score")&&!dto.get("RESPONSE").contains("password"),"directional field exclusion");
            check(page.get("REQ_PI").equals("N")&&page.get("REQ_CREDIT").equals("N"),"known declared paging N");
            check(unknown.get("REQ_PI").equals("U")&&unknown.get("REQ_CREDIT").equals("U"),"unknown id U");
            check(badtype.get("REQ_CREDIT").equals("U"),"incompatible declaration U");
            check(unbound.get("REQ_AUTH").equals("U"),"unbound parameter not classified");
            String yaml="schemaVersion: 1\nsecurity:\n  severityOverrides:\n    WEAK_DIGEST: HIGH\n  exceptions:\n    - id: EX-001\n      rule: WEAK_DIGEST\n      method: GET\n      path: /weak\n      reason: '검토용 예외'\n      type: false-positive\n      expiresAt: '2027-01-01'\n";
            write(root.resolve("jaa.yml"),yaml);settings=Settings.load(root,opts);Row weak=route(r,"/weak");SecurityRules.policy(weak,settings,LocalDate.of(2026,11,28));check(weak.get("POLICY").contains("활성 이슈 0")&&weak.get("ISSUES").contains("WEAK_DIGEST"),"exception original preserved");
            JavaSourceAnalyzer.Result fresh=new JavaSourceAnalyzer(settings).analyze(new SourceScanner().scan(root,settings),null);Row expired=route(fresh,"/weak");SecurityRules.policy(expired,settings,LocalDate.of(2027,1,2));check(expired.get("MAX_SEVERITY").equals("HIGH")&&expired.get("POLICY").contains("만료 — 활성 유지"),"expired active");
            write(root.resolve("jaa.yml"),"security:\n  disabledRules: [WEAK_DIGEST]\n");settings=Settings.load(root,opts);fresh=new JavaSourceAnalyzer(settings).analyze(new SourceScanner().scan(root,settings),null);check(route(fresh,"/weak").get("ISSUES").isEmpty(),"disabled rule not executed");
            write(global,"security:\n  lockedRules: [WEAK_DIGEST]\n");boolean blocked=false;try{Settings.load(root,opts);}catch(IllegalArgumentException expected){blocked=true;}check(blocked,"locked policy cannot disable");
            write(root.resolve("jaa.yml"),"analysis:\n  exclude: [Controller.java]\n");settings=Settings.load(root,opts);check(new SourceScanner().scan(root,settings).files.stream().noneMatch(f->f.relativePath.equals("Controller.java")),"exclude applied");
            write(root.resolve("jaa.yml"),"analysis:\n  includeTests: invalid\n");blocked=false;try{Settings.load(root,opts);}catch(IllegalArgumentException expected){blocked=true;}check(blocked,"bad config rejected");
            Path out=temp.resolve("new-config.yml");check(JaaCli.run(new String[]{"--init-config","--output",out.toString()},new PrintWriter(new StringWriter()),new PrintWriter(new StringWriter()))==0&&Files.exists(out),"CLI template");
        }finally{try(java.util.stream.Stream<Path> stream=Files.walk(temp)){for(Path p:stream.sorted(Comparator.reverseOrder()).toArray(Path[]::new))Files.deleteIfExists(p);}}
        System.out.println("Privacy and policy checks: "+checks+" passed");
    }
}
