package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.analysis.JavaSourceAnalyzer.Row;
import io.javaapplicationanalyzer.config.Settings;
import io.javaapplicationanalyzer.discovery.SourceScanner;
import io.javaapplicationanalyzer.model.*;
import java.nio.file.*;
import java.nio.charset.StandardCharsets;
import java.util.*;

/** Control declarations, incomplete coverage, disabled policy and shared evidence are independent. */
public final class RuleObservationTest {
    private static int checks;
    private static void check(boolean condition,String name){if(!condition)throw new AssertionError(name);checks++;}
    private static RuleEvaluationFact rule(Row row,String id){return row.ruleEvaluations.stream().filter(x->x.ruleId.equals(id)).findFirst().get();}
    public static void main(String[] args)throws Exception{
        Path root=Files.createTempDirectory("jaa-rule-observation");
        try{
            Files.write(root.resolve("Api.java"), ("package fixture; import org.springframework.web.bind.annotation.*; import javax.net.ssl.SSLContext; import javax.crypto.Cipher; import java.security.MessageDigest; import io.github.resilience4j.ratelimiter.annotation.*; "
                    +"@RestController class Api { @GetMapping(\"/one\") void one() throws Exception {helper(); SSLContext.getInstance(\"TLSv1.1\");} "
                    +"@GetMapping(\"/two\") void two(@RequestParam String proto) throws Exception {helper(); SSLContext.getInstance(proto); Cipher.getInstance(\"AES/GCM/NoPadding\");} "
                    +"@GetMapping(\"/shadow\") void shadow(){Other SSLContext=new Other(); SSLContext.getInstance(\"TLSv1.3\");} "
                    +"void helper() throws Exception {SSLContext.getInstance(\"TLSv1.3\");} void unused() throws Exception {MessageDigest.getInstance(\"SHA-256\");}} "
                    +"@RateLimiter(name=\"synthetic-class-policy\") @RestController class Throttled { @GetMapping(\"/class-limit\") String base(){return \"ok\";} "
                    +"@RateLimiter(name=\"synthetic-method-policy\") @GetMapping(\"/method-limit\") String method(){return \"ok\";} } "
                    +"class Other{void getInstance(String x){}} ").getBytes(StandardCharsets.UTF_8));
            Settings settings=Settings.defaults();JavaSourceAnalyzer analyzer=new JavaSourceAnalyzer(settings);
            JavaSourceAnalyzer.Result result=analyzer.analyze(new SourceScanner().scan(root),null);
            Map<String,Row> rows=new HashMap<>();for(Row row:result.rows)if(row.get("ROW_TYPE").equals("API")){SecurityRules.evaluations(row,settings);rows.put(row.get("PATH"),row);}
            Row one=rows.get("/one"),two=rows.get("/two"),shadow=rows.get("/shadow");
            check(one!=null&&two!=null&&shadow!=null,"routes");
            RuleEvaluationFact a=rule(one,"TLS_LEGACY_PROTOCOL"),b=rule(two,"TLS_LEGACY_PROTOCOL");
            check(a.outcomes.contains(RuleEvaluationFact.Outcome.SUSPECTED)&&a.outcomes.contains(RuleEvaluationFact.Outcome.CONTROL_OBSERVED),"weak and observed coexist");
            check(a.findingIds.size()==1&&a.observationIds.size()==1,"distinct evidence");
            check(b.outcomes.contains(RuleEvaluationFact.Outcome.CONTROL_OBSERVED)&&b.outcomes.contains(RuleEvaluationFact.Outcome.CONTROL_UNCONFIRMED),"dynamic value not safe");
            check(b.observationIds.containsAll(a.observationIds)&&b.observationIds.size()==2,"shared method ID");
            check(a.coverage==RuleEvaluationFact.Coverage.INCOMPLETE&&b.coverage==RuleEvaluationFact.Coverage.INCOMPLETE,"no complete or safe claim");
            check(rule(shadow,"TLS_LEGACY_PROTOCOL").outcomes.equals(Collections.singleton(RuleEvaluationFact.Outcome.NOT_ANALYZED)),"shadowed type not standard");
            check(rule(two,"WEAK_CIPHER").outcomes.equals(Collections.singleton(RuleEvaluationFact.Outcome.CONTROL_OBSERVED)),"cipher observed");
            check(rule(two,"WEAK_DIGEST").outcomes.equals(Collections.singleton(RuleEvaluationFact.Outcome.NOT_ANALYZED)),"unlinked method not attached");
            check(a.applicability==RuleEvaluationFact.Applicability.APPLICABLE&&a.execution==RuleEvaluationFact.Execution.EVIDENCE_RECORDED,"actual applicable evaluator evidence");
            check(a.knownSites==2&&a.evaluatedSites==2&&a.unresolvedSites==0&&a.expectedSites==null,"two evaluated sites; full denominator unknown");
            check(b.knownSites==2&&b.evaluatedSites==1&&b.unresolvedSites==1,"mixed resolved and dynamic sites");
            check(rule(shadow,"TLS_LEGACY_PROTOCOL").applicability==RuleEvaluationFact.Applicability.UNKNOWN&&rule(shadow,"TLS_LEGACY_PROTOCOL").knownSites==0,"shadowed receiver is not evaluator site");
            RuleEvaluationFact rateClass=rule(rows.get("/class-limit"),"RATE_LIMIT"),rateMethod=rule(rows.get("/method-limit"),"RATE_LIMIT"),absent=rule(one,"RATE_LIMIT");
            for(RuleEvaluationFact rate:Arrays.asList(rateClass,rateMethod)){
                check(rate.outcomes.equals(Collections.singleton(RuleEvaluationFact.Outcome.CONTROL_UNCONFIRMED))&&rate.findingIds.isEmpty()
                    &&rate.unresolvedSites==1&&rate.coverage==RuleEvaluationFact.Coverage.INCOMPLETE,"declared rate limiter requires actual policy verification");
            }
            check(Collections.disjoint(rateClass.observationIds,rateMethod.observationIds),"method annotation supplies its own source evidence");
            check(absent.outcomes.equals(Collections.singleton(RuleEvaluationFact.Outcome.NOT_ANALYZED))&&absent.coverage==RuleEvaluationFact.Coverage.INCOMPLETE,"absent application declaration cannot rule out gateway policy");
            Row project=new Row("PROJECT","PROJECT","분석 진단");result.ruleObservations().forEach(x->project.ruleObservations.put(x.id,x));result.ruleSites().forEach(x->project.ruleSites.put(x.id,x));SecurityRules.evaluations(project,rows.values(),settings);
            check(rule(project,"TLS_LEGACY_PROTOCOL").observationIds.size()==2,"project deduplicated controls");
            check(rule(project,"WEAK_DIGEST").observationIds.size()==1,"unlinked control in project");
            check(rule(project,"RATE_LIMIT").knownSites==2&&rule(project,"RATE_LIMIT").unresolvedSites==2,"class and method rate limiter declarations deduplicate by site");
            check(rule(project,"TLS_LEGACY_PROTOCOL").knownSites==3,"project shared site deduplication");
            check(rule(project,"TLS_LEGACY_PROTOCOL").evaluatedSites==2&&rule(project,"TLS_LEGACY_PROTOCOL").unresolvedSites==1,"project site states");
            Set<String> symbols=new HashSet<>();result.symbols().forEach(x->symbols.add(x.id));
            for(RuleObservationFact fact:result.ruleObservations()){check(symbols.contains(fact.symbolId),"observation has symbol");check(!fact.evidence.contains("TLSv1")&&!fact.evidence.contains("SHA-256")&&!fact.evidence.contains("AES/GCM")&&!fact.evidence.contains("synthetic-"),"literal not exported");}
            try{result.ruleObservations().clear();throw new AssertionError("mutable observations");}catch(UnsupportedOperationException expected){checks++;}
            try{a.observationIds.clear();throw new AssertionError("mutable links");}catch(UnsupportedOperationException expected){checks++;}
            Path cfg=root.resolve("global.yml");Files.write(cfg,"schemaVersion: 1\nsecurity:\n  disabledRules: [TLS_LEGACY_PROTOCOL]\n".getBytes(StandardCharsets.UTF_8));
            Settings disabled=Settings.load(root,Collections.singletonMap("--global-config",cfg.toString()));
            JavaSourceAnalyzer.Result off=new JavaSourceAnalyzer(disabled).analyze(new SourceScanner().scan(root),null);
            check(off.ruleObservations().stream().noneMatch(x->x.ruleId.equals("TLS_LEGACY_PROTOCOL")),"disabled observations absent");
            check(off.rows.stream().noneMatch(x->x.issueRule.equals("TLS_LEGACY_PROTOCOL")),"disabled finding absent");
            check(off.ruleSites().stream().filter(x->x.ruleId.equals("TLS_LEGACY_PROTOCOL")).count()==3&&off.ruleSites().stream().filter(x->x.ruleId.equals("TLS_LEGACY_PROTOCOL")).allMatch(x->x.state==RuleSiteFact.State.DISABLED),"disabled evaluator sites retained");
            Row offRow=off.rows.stream().filter(x->x.get("PATH").equals("/one")).findFirst().get();SecurityRules.evaluations(offRow,disabled);
            check(rule(offRow,"TLS_LEGACY_PROTOCOL").disabledSites==2&&rule(offRow,"TLS_LEGACY_PROTOCOL").execution==RuleEvaluationFact.Execution.DISABLED,"disabled applicability independent of execution");
            for(RuleSiteFact site:result.ruleSites())check(symbols.contains(site.symbolId),"site symbol exists");
            System.out.println("Rule observation checks: "+checks+" passed");
        }finally{try(java.util.stream.Stream<Path> paths=Files.walk(root)){for(Path path:paths.sorted(Comparator.reverseOrder()).toArray(Path[]::new))Files.deleteIfExists(path);}}
    }
}
