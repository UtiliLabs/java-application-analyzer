package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.config.Settings;
import io.javaapplicationanalyzer.model.*;
import java.util.*;
import java.nio.file.*;

/** Rule declaration denominators and scoped evidence are independent of enabled findings. */
public final class WebRuleScopeTest {
    private static int checks;
    private static void check(boolean condition,String description){if(!condition)throw new AssertionError(description);checks++;}
    private static AnalysisSnapshot evaluate(Path root,String source,Settings settings)throws Exception{
        EngineScopeTest.write(root,"Cases.java",source);
        return EngineScopeTest.run(root,settings);
    }
    private static void counts(AnalysisSnapshot snap,String id,Integer expected,int evaluated,int unresolved,int disabled,int findings){
        RuleEvaluationFact rule=EngineScopeTest.rule(snap,id);
        check(Objects.equals(rule.expectedSites,expected),id+" denominator: "+rule.expectedSites+" expected "+expected);
        check(rule.evaluatedSites==evaluated&&rule.unresolvedSites==unresolved&&rule.disabledSites==disabled,id+" site states: "+rule.evaluatedSites+"/"+rule.unresolvedSites+"/"+rule.disabledSites);
        check(rule.knownSites==evaluated+unresolved+disabled,id+" known sites");
        check(rule.findingIds.size()==findings,id+" findings: "+rule.findingIds.size());
        check(rule.coverage==(disabled>0?RuleEvaluationFact.Coverage.DISABLED:expected!=null&&unresolved==0?RuleEvaluationFact.Coverage.COMPLETE:RuleEvaluationFact.Coverage.INCOMPLETE),id+" coverage: "+rule.coverage);
    }
    public static void main(String[] args)throws Exception{
        Path root=Files.createTempDirectory("jaa-web-rule");
        try{
            Settings defaults=Settings.defaults();
            String imports="import org.springframework.web.bind.annotation.*;";
            String cors=imports+"@RestController @CrossOrigin(\"*\") class Cases{ @GetMapping(\"/a\") @CrossOrigin(\"https://example.invalid\") String a(){return \"a\";} @GetMapping(\"/b\") @CrossOrigin(origins=\"${ALLOWED}\") String b(){return \"b\";} @CrossOrigin(\"*\") void noRoute(){} }";
            AnalysisSnapshot snap=evaluate(root,cors,defaults);
            counts(snap,"CORS_OPEN",4,2,2,0,1);
            for(JavaSourceAnalyzer.Row row:snap.projectRows())if(row.get("ROW_TYPE").equals("API")){
                check(row.ruleSites.values().stream().filter(x->x.ruleId.equals("CORS_OPEN")).count()==2,"class CORS site linked to method route");
            }
            counts(evaluate(root,imports+"@RestController class Cases{@GetMapping(\"/a\") @CrossOrigin String a(){return \"a\";}}",defaults),"CORS_OPEN",1,0,1,0,0);
            counts(evaluate(root,imports+"@RestController class Cases{@GetMapping(\"/a\") @CrossOrigin(origins={\"https://example.invalid\"}) String a(){return \"a\";}}",defaults),"CORS_OPEN",1,1,0,0,0);
            counts(evaluate(root,"class Cases{@CrossOrigin(\"*\") void a(){}}",defaults),"CORS_OPEN",null,0,0,0,0);
            String handler=imports+"class Cases{@ExceptionHandler(Exception.class) String a(Exception ex,boolean flag){if(flag)return (ex.getMessage());return \"safe\";} @ExceptionHandler(Exception.class) String b(Exception ex){java.util.function.Supplier<String> s=()->{return ex.getMessage();};return \"safe\";} @ExceptionHandler(Exception.class) Object c(Exception ex){return wrap(ex.getMessage());} Object wrap(String v){return v;}}";
            counts(evaluate(root,handler,defaults),"ERROR_LEAK",4,3,1,0,1);
            counts(evaluate(root,imports+"class Cases{@ExceptionHandler(Exception.class) String a(Exception ex){return \"safe\";}}",defaults),"ERROR_LEAK",1,1,0,0,0);
            counts(evaluate(root,"class Cases{@ExceptionHandler void a(){}}",defaults),"ERROR_LEAK",null,0,0,0,0);
            counts(evaluate(root,imports+"interface Cases{@ExceptionHandler String a(Exception ex);}",defaults),"ERROR_LEAK",null,0,0,0,0);
            Files.write(root.resolve("jaa.yml"),Arrays.asList("security:","  disabledRules: [CORS_OPEN, ERROR_LEAK]"));
            Settings disabled=Settings.load(root,Collections.emptyMap());
            counts(evaluate(root,cors,disabled),"CORS_OPEN",4,0,0,4,0);
            counts(evaluate(root,handler,disabled),"ERROR_LEAK",4,0,0,4,0);
            System.out.println("Web rule scope checks: "+checks+" passed");
        }finally{try(java.util.stream.Stream<Path> walk=Files.walk(root)){for(Path p:walk.sorted(Comparator.reverseOrder()).toArray(Path[]::new))Files.deleteIfExists(p);}}
    }
}
