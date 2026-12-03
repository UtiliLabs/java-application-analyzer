package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.config.Settings;
import io.javaapplicationanalyzer.model.*;
import java.util.*;
import java.nio.file.*;

/** Independent expected targets from declaration identities, not findings. */
public final class TransportRuleScopeTest {
    private static int checks;
    private static void check(boolean condition,String description){if(!condition)throw new AssertionError(description);checks++;}
    private static RuleEvaluationFact evaluate(Path root,String source,Settings settings)throws Exception{
        EngineScopeTest.write(root,"Cases.java",source);
        return EngineScopeTest.rule(EngineScopeTest.run(root,settings),"HTTP_CLEAR");
    }
    private static void counts(RuleEvaluationFact rule,Integer expected,int evaluated,int unresolved,int disabled,int findings){
        check(Objects.equals(rule.expectedSites,expected),"denominator: "+rule.expectedSites+" expected "+expected);
        check(rule.evaluatedSites==evaluated&&rule.unresolvedSites==unresolved&&rule.disabledSites==disabled,"site states: "+rule.evaluatedSites+"/"+rule.unresolvedSites+"/"+rule.disabledSites);
        check(rule.knownSites==evaluated+unresolved+disabled,"known sites");
        check(rule.findingIds.size()==findings,"findings: "+rule.findingIds.size());
        check(rule.coverage==(disabled>0?RuleEvaluationFact.Coverage.DISABLED:expected!=null&&unresolved==0?RuleEvaluationFact.Coverage.COMPLETE:RuleEvaluationFact.Coverage.INCOMPLETE),"coverage: "+rule.coverage);
    }
    public static void main(String[] args)throws Exception{
        Path root=Files.createTempDirectory("jaa-transport-rule");
        try{
            Settings defaults=Settings.defaults();
            String urls="import java.net.URL;class Cases{void test(String dynamic)throws Exception{new URL(\"http://example.invalid\");new URL(\"https://example.invalid\");new URL(dynamic);new URL(\"http\",\"example.invalid\",\"/a\");new URL(\"https\",\"example.invalid\",443,\"/a\");}}";
            counts(evaluate(root,urls,defaults),5,4,1,0,2);
            counts(evaluate(root,"import java.net.URL;class Cases{void test()throws Exception{new URL(\"https://example.invalid\");}}",defaults),1,1,0,0,0);
            counts(evaluate(root,"class Cases{void test(){}}",defaults),0,0,0,0,0);
            counts(evaluate(root,"import java.net.URL;class Cases{Object init=new URL(\"http://example.invalid\");}",defaults),null,0,0,0,0);
            counts(evaluate(root,"import org.springframework.web.client.RestTemplate;class Cases{void test(RestTemplate r,String unknown){r.getForObject(\"https://example.invalid\",String.class);r.getForObject(unknown,String.class);r.getForObject(\"http://example.invalid\",String.class);}}",defaults),3,2,1,0,1);
            String external="import org.springframework.web.bind.annotation.*;import org.springframework.web.client.*;"
                    +"import org.springframework.http.HttpMethod;import java.net.URI;"
                    +"@RestController class Cases{RestOperations client;RestOperations client(){return client;}"
                    +"@GetMapping(\"/transfer\") String send(@RequestParam String email){"
                    +"String address=\"https://synthetic-user:placeholder@example.invalid/send?token=synthetic-marker#fragment-marker\";"
                    +"return client().postForObject(URI.create(address),email,String.class);}"
                    +"@GetMapping(\"/exchange\") void exchange(){client.exchange(\"http://example.invalid/records\",HttpMethod.GET,null,String.class);}"
                    +"@GetMapping(\"/unknown\") String unknown(@RequestParam String destination){return client.getForObject(destination,String.class);}}";
            EngineScopeTest.write(root,"Cases.java",external);
            Map<String,JavaSourceAnalyzer.Row> endpoints=new HashMap<>();
            for(JavaSourceAnalyzer.Row row:EngineScopeTest.run(root,defaults).projectRows())if(row.get("ROW_TYPE").equals("API"))endpoints.put(row.get("PATH"),row);
            JavaSourceAnalyzer.Row transfer=endpoints.get("/transfer"),exchange=endpoints.get("/exchange");
            check(transfer.get("EXTERNAL").contains("POST / https://example.invalid/send")&&transfer.get("EXT_IN").contains("응답")
                    &&transfer.get("EXT_OUT").contains("email")&&transfer.get("TRANSPORT").contains("HTTPS"),"typed URI address, directions and protected origin");
            check(transfer.cells.values().stream().noneMatch(value->value.contains("synthetic-user")||value.contains("placeholder")
                    ||value.contains("synthetic-marker")||value.contains("fragment-marker")),"address strips credentials, query and fragment");
            check(exchange.get("TRANSPORT").contains("GET / http://example.invalid/records")&&exchange.get("ISSUES").contains("HTTP_CLEAR"),
                    "explicit method in typed exchange and existing cleartext risk");
            check(endpoints.get("/unknown").get("TRANSPORT").isEmpty()&&endpoints.get("/unknown").get("EXTERNAL").contains("주소 미확인"),
                    "dynamic address remains unresolved");
            String field="import org.springframework.web.bind.annotation.*;import org.springframework.web.client.RestTemplate;"
                    +"@RestController class Cases{RestTemplate client;"
                    +"static final String ENDPOINT=\"http://synthetic-user:placeholder@example.invalid/send?token=synthetic-marker#fragment-marker\";"
                    +"static final String SECURE=\"https://example.invalid\";"
                    +"@GetMapping(\"/bare\") void bare(@RequestParam String email){client.postForObject(ENDPOINT,email,String.class);}"
                    +"@GetMapping(\"/qualified\") void qualified(@RequestParam String email){client.postForObject(Cases.ENDPOINT,email,String.class);}"
                    +"@GetMapping(\"/concat\") void concat(@RequestParam String email){client.postForObject(SECURE+\"/send\",email,String.class);}"
                    +"@GetMapping(\"/shadow\") void shadow(@RequestParam String ENDPOINT){client.postForObject(ENDPOINT+\"/x\",ENDPOINT,String.class);}"
                    +"@GetMapping(\"/local\") void local(@RequestParam String email){String ENDPOINT=\"https://example.invalid/local\";client.postForObject(ENDPOINT,email,String.class);}"
                    +"@GetMapping(\"/block\") void block(@RequestParam String email){{String ENDPOINT=email;client.postForObject(ENDPOINT,email,String.class);}client.postForObject(ENDPOINT,email,String.class);}}";
            EngineScopeTest.write(root,"Cases.java",field);
            AnalysisSnapshot fieldAddresses=EngineScopeTest.run(root,defaults);
            counts(EngineScopeTest.rule(fieldAddresses,"HTTP_CLEAR"),7,5,2,0,3);
            endpoints.clear();
            for(JavaSourceAnalyzer.Row row:fieldAddresses.projectRows())if(row.get("ROW_TYPE").equals("API"))endpoints.put(row.get("PATH"),row);
            for(String route:Arrays.asList("/bare","/qualified","/block")){
                JavaSourceAnalyzer.Row row=endpoints.get(route);
                check(row.get("EXTERNAL").contains("POST / http://example.invalid/send")&&row.get("TRANSPORT").contains("HTTP")
                        &&row.get("EXT_OUT").contains("email")&&row.get("ISSUES").contains("HTTP_CLEAR"),"resolved HTTP field candidate "+route);
                check(row.cells.values().stream().noneMatch(value->value.contains("synthetic-user")||value.contains("placeholder")
                        ||value.contains("synthetic-marker")||value.contains("fragment-marker")),"field address is sanitized "+route);
            }
            check(endpoints.get("/concat").get("TRANSPORT").contains("POST / https://example.invalid/send")
                    &&!endpoints.get("/concat").get("ISSUES").contains("HTTP_CLEAR"),"HTTPS field concatenation");
            check(endpoints.get("/local").get("TRANSPORT").contains("POST / https://example.invalid/local")
                    &&!endpoints.get("/local").get("ISSUES").contains("HTTP_CLEAR"),"local declaration shadows HTTP field");
            check(endpoints.get("/shadow").get("EXTERNAL").contains("주소 미확인")&&endpoints.get("/shadow").get("TRANSPORT").isEmpty(),
                    "dynamic parameter shadows field throughout concatenation");
            counts(evaluate(root,"import org.springframework.web.client.RestClient;class Cases{void test(RestClient r){r.put().uri(\"http://example.invalid\").body(\"x\").retrieve();r.get().uri(\"https://example.invalid\").retrieve();}}",defaults),2,2,0,0,1);
            counts(evaluate(root,"import java.net.http.*;import java.net.URI;class Cases{void test(HttpClient c)throws Exception{HttpRequest r=HttpRequest.newBuilder(URI.create(\"http://example.invalid\")).build();c.send(r,HttpResponse.BodyHandlers.ofString());}}",defaults),1,0,1,0,0);
            counts(evaluate(root,"class Cases{void test(Object r){r.retrieve();}}",defaults),null,0,0,0,0);
            Files.write(root.resolve("jaa.yml"),Arrays.asList("security:","  disabledRules: [HTTP_CLEAR]"));
            Settings disabled=Settings.load(root,Collections.emptyMap());
            counts(evaluate(root,urls,disabled),5,0,0,5,0);
            RuleSiteFact a=new RuleSiteFact("HTTP_CLEAR","s","1","Cases.java:1",RuleSiteFact.State.EVALUATED);
            RuleSiteFact b=new RuleSiteFact("HTTP_CLEAR","s","1","Cases.java:1",RuleSiteFact.State.UNRESOLVED);
            RuleSiteFact c=new RuleSiteFact("HTTP_CLEAR","s","1","Cases.java:2",RuleSiteFact.State.EVALUATED);
            check(RuleSiteFact.merge(a,b).state==RuleSiteFact.State.UNRESOLVED&&RuleSiteFact.merge(b,a).state==RuleSiteFact.State.UNRESOLVED,"merge order invariant");
            check(RuleSiteFact.merge(a,c).state==RuleSiteFact.State.UNRESOLVED,"site identity collision must be unresolved");
            check(RuleSiteFact.merge(a,a)==a,"idempotent merge");
            RuleScopeProof proof=new RuleScopeProof("HTTP_CLEAR","test",Collections.singleton(a.id),true);
            for(List<RuleSiteFact> sites:Arrays.asList(Arrays.asList(a,b),Arrays.asList(b,a))){
                RuleEvaluationFact f=new RuleEvaluationFact("HTTP_CLEAR",RuleEvaluationFact.Coverage.COMPLETE,Collections.emptySet(),Collections.emptyList(),Collections.emptyList(),sites,false,proof);
                check(f.coverage==RuleEvaluationFact.Coverage.INCOMPLETE&&f.knownSites==1&&f.unresolvedSites==1&&f.evaluatedSites==0,"conflicting visits cannot certify rule coverage");
            }
            System.out.println("Transport rule scope checks: "+checks+" passed");
        }finally{try(java.util.stream.Stream<Path> walk=Files.walk(root)){for(Path p:walk.sorted(Comparator.reverseOrder()).toArray(Path[]::new))Files.deleteIfExists(p);}}
    }
}
