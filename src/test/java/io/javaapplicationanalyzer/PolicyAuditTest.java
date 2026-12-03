package io.javaapplicationanalyzer;

import io.javaapplicationanalyzer.analysis.*;
import io.javaapplicationanalyzer.analysis.JavaSourceAnalyzer.Row;
import io.javaapplicationanalyzer.config.*;
import io.javaapplicationanalyzer.cli.JaaCli;
import io.javaapplicationanalyzer.model.StableId;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.time.LocalDate;
import java.util.*;

/** 예외 범위·UTC 만료·중복 충돌·원본/유효 집계 및 실제 manifest의 독립 정답 검사. */
public final class PolicyAuditTest {
    private static int checks;
    private static void check(boolean yes,String label){checks++;if(!yes)throw new AssertionError(label);}
    private static void write(Path file,String text)throws IOException{Files.write(file,text.getBytes(StandardCharsets.UTF_8));}
    private static String read(Path file)throws IOException{return new String(Files.readAllBytes(file),StandardCharsets.UTF_8);}
    private static String exception(String id,String rule,String conditions,String date,String reason){return "    - id: "+id+"\n      rule: "+rule+"\n"+conditions+"      type: accepted-risk\n      reason: '"+reason+"'\n"+(date.isEmpty()?"":"      expiresAt: '"+date+"'\n");}
    private static Settings settings(Path root,String yaml)throws IOException{write(root.resolve("jaa.yml"),yaml);return Settings.load(root,Collections.singletonMap("--global-config",root.resolve("global.yml").toString()));}
    private static Row api(String path,Row issue){Row r=new Row(StableId.of("API",path),"API","API 상세");r.put("METHOD","GET");r.put("PATH",path);SecurityRules.link(r,issue);return r;}
    private static Map<?,?> map(Object o){return (Map<?,?>)o;}
    /** 정책이 다른 범위 또는 원본 이슈를 숨기지 않는지 확인한다. */
    public static void main(String[] args)throws Exception{
        Path temp=Files.createTempDirectory("jaa-policy-audit-");
        try{
            Path root=Files.createDirectory(temp.resolve("source"));write(root.resolve("global.yml"),"schemaVersion: 1\n");
            LocalDate date=LocalDate.of(2026,11,29);
            Row finding=SecurityRules.candidate("WEAK_DIGEST","Api.java:10","shared",new io.javaapplicationanalyzer.model.FindingScope("Api.java","sample.Service","work()"));
            String base="security:\n  severityOverrides:\n    WEAK_DIGEST: HIGH\n  exceptions:\n";
            String narrow=exception("EX-A","WEAK_DIGEST","      method: GET\n      path: /a\n      file: Api.java\n","2026-11-29","승인된 검토 사유");
            Settings policy=settings(root,base+narrow);
            Row a=api("/a",finding),b=api("/b",finding);
            SecurityRules.PolicyDecision da=SecurityRules.policy(a,policy,date).get(0),db=SecurityRules.policy(b,policy,date).get(0);
            SecurityRules.summarize(a);SecurityRules.summarize(b);
            check(!da.active&&db.active,"scope AND and unrelated API active");check(da.matched.contains("EX-A")&&db.matched.isEmpty(),"matched ids exact");
            check(a.get("ISSUES").contains("MEDIUM")&&a.get("SUSPECT_COUNT").equals("1"),"original issue unchanged");
            check(a.get("SEVERITY_COUNTS").contains("원본 MEDIUM 의심 1")&&a.get("SEVERITY_COUNTS").contains("유효 위험도 HIGH / 예외 / 의심 1"),"original and effective severity separated");
            check(b.get("MAX_SEVERITY").equals("HIGH")&&b.get("SEVERITY_COUNTS").contains("HIGH / 활성 / 의심 1"),"active override consistent");
            check(a.get("POLICY").contains("승인된 검토 사유"),"review reason retained");
            Row expired=api("/a",finding);SecurityRules.PolicyDecision de=SecurityRules.policy(expired,policy,date.plusDays(1)).get(0);check(de.active&&de.expired,"UTC date expiration boundary");
            policy=settings(root,base+narrow+exception("EX-B","WEAK_DIGEST","      file: Api.java\n","","password=SECRET_TEST_VALUE"));
            Row conflict=api("/a",finding);SecurityRules.PolicyDecision dc=SecurityRules.policy(conflict,policy,date).get(0);
            check(dc.active&&dc.conflict&&dc.matched.size()==2,"overlapping valid exceptions fail closed");check(!conflict.get("POLICY").contains("SECRET_TEST_VALUE")&&conflict.get("POLICY").contains("보호 처리"),"redaction");
            String sqlId=StableId.of("SQL","one");Row sql=new Row(sqlId,"UNLINKED","DB·SQL");Row sqlIssue=SecurityRules.candidate("SQL_DYNAMIC","Mapper.xml / mapper a.b","one");Row unrelated=SecurityRules.candidate("SQL_DYNAMIC","Other.xml / mapper a.c","two");SecurityRules.link(sql,sqlIssue);Row route=api("/sql",sqlIssue);SecurityRules.link(route,unrelated);route.relatedSql.put(sqlId,sql);
            policy=settings(root,"security:\n  exceptions:\n"+exception("EX-SQL","SQL_DYNAMIC","      sqlId: "+sqlId+"\n","","정적 검토"));
            List<SecurityRules.PolicyDecision> ds=SecurityRules.policy(route,policy,date);check(ds.stream().anyMatch(d->d.findingId.equals(sqlIssue.get("ENTRY_ID"))&&!d.active),"SQL linked issue exception");check(ds.stream().anyMatch(d->d.findingId.equals(unrelated.get("ENTRY_ID"))&&d.active),"unrelated SQL remains active");check(!SecurityRules.policy(sql,policy,date).get(0).active,"SQL source row match");
            boolean invalid=false;try{settings(root,"security:\n  exceptions:\n"+exception("BAD","SQL_DYNAMIC","      sqlId: '*'\n","","test"));}catch(IllegalArgumentException e){invalid=true;}check(invalid,"invalid SQL id rejected");
            // 선언 범위의 모든 조건은 AND이며 보고서 표현을 바꿔도 결과가 변하지 않는다.
            String exact="      file: Api.java\n      className: sample.Service\n      methodSignature: 'work()'\n      method: GET\n      path: /a\n      apiId: "+StableId.of("API","/a")+"\n      findingId: "+finding.finding.id+"\n";
            policy=settings(root,base+exception("EX-ALL","WEAK_DIGEST",exact,"","정확한 범위"));
            Row exactRow=api("/a",finding);exactRow.put("EVIDENCE","Unrelated.java:99");
            check(!SecurityRules.policy(exactRow,policy,date).get(0).active,"all selectors AND independent of display");
            exactRow.put("ISSUES","changed presentation only");exactRow.put("POLICY","changed presentation only");SecurityRules.summarize(exactRow);
            check(exactRow.get("SUSPECT_COUNT").equals("1")&&exactRow.get("SEVERITY_COUNTS").contains("유효 위험도 HIGH / 예외 / 의심 1"),"original and effective counts independent of display text");
            for(String different:Arrays.asList(exact.replace("Api.java","Other.java"),exact.replace("sample.Service","sample.Service2"),exact.replace("work()","work(String)"),exact.replace("method: GET","method: POST"),exact.replace("path: /a","path: /b"),exact.replace(StableId.of("API","/a"),StableId.of("API","/other")),exact.replace(finding.finding.id,StableId.of("SEC","other")))){
                Settings mismatch=settings(root,base+exception("EX-MISS","WEAK_DIGEST",different,"","검토"));
                check(SecurityRules.policy(api("/a",finding),mismatch,date).get(0).active,"single mismatched selector leaves active");
            }
            Settings wrongRule=settings(root,base+exception("EX-OTHER","WEAK_CIPHER",exact,"","검토"));
            check(SecurityRules.policy(api("/a",finding),wrongRule,date).get(0).active,"rule mismatch remains active");
            String classOnly="      className: sample.Service\n";
            Settings classPolicy=settings(root,base+exception("EX-CLASS","WEAK_DIGEST",classOnly,"","검토"));
            check(!SecurityRules.policy(api("/a",finding),classPolicy,date).get(0).active,"exact class-only selector");
            check(!SecurityRules.policy(api("/b",finding),classPolicy,date).get(0).active,"same declaration on other API for class-only selector");
            Row fake=SecurityRules.candidate("WEAK_DIGEST","Api.java:10","unknown");
            check(SecurityRules.policy(api("/a",fake),classPolicy,date).get(0).active,"missing declaration cannot exempt");
            Settings filePolicy=settings(root,base+exception("EX-FILE","WEAK_DIGEST","      file: Api.java\n","","검토"));
            check(SecurityRules.policy(api("/a",fake),filePolicy,date).get(0).active,"display-only location cannot exempt");
            Row longerFile=SecurityRules.candidate("WEAK_DIGEST","Api.java:other:10","different",io.javaapplicationanalyzer.model.FindingScope.file("Api.java:other"));
            check(SecurityRules.policy(api("/a",longerFile),filePolicy,date).get(0).active,"relative file exact, not prefix");
            for(String bad:Arrays.asList("      className: 'sample.*'\n","      methodSignature: 'work()'\n","      className: sample.Service\n      methodSignature: 'work(*)'\n","      file: 'src/**'\n","      file: 'C:/Api.java'\n","      findingId: '*'\n","      apiId: '*'\n","      method: GET\n      path: '/a/*'\n","      method: GET\n","")){
                boolean rejected=false;try{settings(root,base+exception("EX-BAD","WEAK_DIGEST",bad,"","검토"));}catch(IllegalArgumentException expected){rejected=true;}check(rejected,"reject broad or malformed selector: "+bad);
            }
            boolean duplicate=false;try{settings(root,base+exception("EX-DUP","WEAK_DIGEST",classOnly,"","검토")+exception("EX-DUP","WEAK_DIGEST",classOnly,"","검토"));}catch(IllegalArgumentException expected){duplicate=true;}check(duplicate,"duplicate ID rejected");
            check(!settings(root,base+exception("EX-FP","WEAK_DIGEST",classOnly,"","검토")).fingerprint().equals(settings(root,base+exception("EX-FP","WEAK_DIGEST",classOnly+"      methodSignature: 'work()'\n","","검토")).fingerprint()),"selector included in fingerprint");
            // 모든 예외 유형에서 만료 전·당일·다음날의 활성 및 원본 상태를 독립 확인한다.
            for(String type:Arrays.asList("false-positive","accepted-risk","intended-behavior")){
                String metadata=base+narrow.replace("accepted-risk",type)+"      reference: QA-REF-01\n      registeredBy: 'REG_PERSON_SENTINEL'\n      approvedBy: 'APP_PERSON_SENTINEL'\n";
                policy=settings(root,metadata);
                String fingerprint=policy.fingerprint();
                check(policy.exceptions.get(0).reference.equals("QA-REF-01")&&policy.exceptions.get(0).registeredBy.equals("REG_PERSON_SENTINEL")&&policy.exceptions.get(0).approvedBy.equals("APP_PERSON_SENTINEL"),"metadata parsed");
                for(int day=-1;day<=1;day++){
                    Row scoped=api("/a",finding);
                    SecurityRules.PolicyDecision d=SecurityRules.policy(scoped,policy,date.plusDays(day)).get(0);
                    check(d.active==(day>0)&&d.expired==(day>0)&&scoped.get("ISSUES").contains("WEAK_DIGEST"),"expiry and original "+type+" "+day);
                    String report=scoped.get("POLICY");
                    check(report.contains(type)&&report.contains("QA-REF-01")&&report.contains("승인자 지정됨")&&report.contains("실제 인증 미확인")&&!report.contains("PERSON_SENTINEL"),"metadata safe display");
                }
                check(!settings(root,metadata.replace("QA-REF-01","QA-REF-02")).fingerprint().equals(fingerprint),"metadata affects effective fingerprint");
                for(String key:Arrays.asList("reference","registeredBy","approvedBy")){
                    boolean rejected=false;try{settings(root,metadata.replaceFirst("(?m)"+key+": .*",key+": [invalid]"));}catch(IllegalArgumentException expected){rejected=true;}
                    check(rejected,"invalid metadata type "+key);
                }
            }
            for(String invalidRule:Arrays.asList(narrow.replace("accepted-risk","unsupported"),narrow.replace("'승인된 검토 사유'","' '"),narrow.replace("2026-11-29","2026-02-30"))){
                boolean rejected=false;try{settings(root,base+invalidRule);}catch(IllegalArgumentException expected){rejected=true;}check(rejected,"invalid exception contract");
            }
            // 조직 잠금이 3개 계층 합성 중 유지되고 위험도 상향 후 다시 하향할 수 없는지 검증한다.
            Path global=root.resolve("global.yml"),explicit=root.resolve("explicit.yml");
            Map<String,String> layers=new HashMap<>();layers.put("--global-config",global.toString());layers.put("--config",explicit.toString());
            write(global,"security:\n  lockedRules: [WEAK_DIGEST]\n  severityOverrides:\n    WEAK_DIGEST: HIGH\n");
            write(root.resolve("jaa.yml"),"security:\n  lockedRules: []\n  severityOverrides:\n    WEAK_DIGEST: CRITICAL\n");
            write(explicit,"security:\n  lockedRules: []\n");
            Settings locked=Settings.load(root,layers);
            check(locked.locked.contains("WEAK_DIGEST")&&locked.severity("WEAK_DIGEST").equals("CRITICAL")&&locked.enabled("WEAK_DIGEST"),"lock survives lower empty lists and raise");
            for(String attempt:Arrays.asList("security:\n  disabledRules: [WEAK_DIGEST]\n","security:\n  severityOverrides:\n    WEAK_DIGEST: HIGH\n","security:\n  exceptions:\n"+narrow)){
                write(explicit,attempt);boolean blocked=false;try{Settings.load(root,layers);}catch(IllegalArgumentException expected){blocked=true;}check(blocked,"explicit layer lock bypass rejected");
            }
            write(explicit,"schemaVersion: 1\n");
            for(String attempt:Arrays.asList("security:\n  disabledRules: [WEAK_DIGEST]\n","security:\n  severityOverrides:\n    WEAK_DIGEST: MEDIUM\n","security:\n  exceptions:\n"+narrow)){
                write(root.resolve("jaa.yml"),attempt);boolean blocked=false;try{Settings.load(root,layers);}catch(IllegalArgumentException expected){blocked=true;}check(blocked,"root layer lock bypass rejected");
            }
            Files.delete(explicit);write(global,"schemaVersion: 1\n");
            // 실제 공통 서비스 호출을 두 API가 공유한다. 보고서와 manifest에서 중복 집계하지 않는다.
            write(root.resolve("Api.java"),"package sample; import org.springframework.web.bind.annotation.*; import java.security.MessageDigest; @RestController class Api { Service svc; @GetMapping(\"/a\") void a(){svc.work();} @GetMapping(\"/b\") void b(){svc.work();} } class Service { void work(){MessageDigest.getInstance(\"MD5\");} }");
            write(root.resolve("jaa.yml"),base+exception("EX-A","WEAK_DIGEST","      method: GET\n      path: /a\n","","검토 사유")+exception("EX-MISSING","WEAK_DIGEST","      method: GET\n      path: /missing\n","2020-01-01","검토 사유"));
            Path out=temp.resolve("output");int code=JaaCli.run(new String[]{"-s",root.toString(),"-o",out.toString(),"--global-config",root.resolve("global.yml").toString(),"-f","json,xlsx"},new PrintWriter(new StringWriter()),new PrintWriter(new StringWriter()));check(code==3,"actual CLI stays partial");
            Map<?,?> summary=map(map(JsonReader.parse(read(out.resolve("manifest.json")))).get("policySummary"));
            check(new java.math.BigDecimal("1").equals(summary.get("uniqueIssues")),"project counts shared finding once");check(new java.math.BigDecimal("1").equals(summary.get("activeIssues"))&&new java.math.BigDecimal("0").equals(summary.get("fullyExemptIssues")),"any active scope keeps finding active");
            check(summary.get("matchedExceptionIds").equals(Collections.singletonList("EX-A")),"matched report");check(summary.get("unmatchedExceptionIds").equals(Collections.singletonList("EX-MISSING")),"unmatched diagnostic");check(summary.get("expiredExceptionIds").equals(Collections.singletonList("EX-MISSING")),"expired unmatched policy visible");
            String model=read(out.resolve("analysis-result.json"));check(model.contains("미매칭 — 부분 분석")&&model.contains("프로젝트 고유 이슈 1"),"project report policy summary");
        }finally{try(java.util.stream.Stream<Path> files=Files.walk(temp)){for(Path p:files.sorted(Comparator.reverseOrder()).toArray(Path[]::new))Files.deleteIfExists(p);}}
        System.out.println("Policy audit checks: "+checks+" passed");
    }
}
