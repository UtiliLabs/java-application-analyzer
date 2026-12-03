package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.config.Settings;
import io.javaapplicationanalyzer.model.*;
import java.nio.file.*;
import java.util.*;

public final class RequestBodyRuleScopeTest {
    private static int checks;
    private static final String PREFIX="import org.springframework.web.bind.annotation.*; import jakarta.persistence.Entity; ";
    private static final String ENTITY="@Entity(name=\"invalid entity name\") class Account {public String name;} class Input {public String name;} ";
    private static final String ROUTES="@RestController class Api {@PostMapping(\"/entity\") void a(@RequestBody Account a){} @PostMapping(\"/dto\") void b(@RequestBody Input b){} @PostMapping(\"/scalar\") void c(@RequestBody String s){}} ";
    private static void check(boolean ok,String why){if(!ok)throw new AssertionError(why);checks++;}
    private static RuleEvaluationFact counts(Path root,Settings settings,Integer expected,int evaluated,int unresolved,int disabled,int findings)throws Exception{
        RuleEvaluationFact rule=EngineScopeTest.rule(EngineScopeTest.run(root,settings),RequestBodyRuleCoverage.RULE);
        check(Objects.equals(rule.expectedSites,expected),"expected "+expected+" actual "+rule.expectedSites);
        check(rule.evaluatedSites==evaluated,"evaluated "+rule.evaluatedSites);
        check(rule.unresolvedSites==unresolved,"unresolved "+rule.unresolvedSites);
        check(rule.disabledSites==disabled,"disabled "+rule.disabledSites);
        check(rule.findingIds.size()==findings,"findings "+rule.findingIds.size());
        check(rule.knownSites==evaluated+unresolved+disabled,"known sites");
        check(rule.coverage==(!settings.enabled(RequestBodyRuleCoverage.RULE)?RuleEvaluationFact.Coverage.DISABLED:expected!=null&&unresolved==0?RuleEvaluationFact.Coverage.COMPLETE:RuleEvaluationFact.Coverage.INCOMPLETE),"coverage "+rule.coverage);
        return rule;
    }
    public static void main(String[] args)throws Exception{
        Path root=Files.createTempDirectory("jaa-request-body-rule-");
        try{
            EngineScopeTest.write(root,"Api.java",PREFIX+ENTITY+ROUTES);
            RuleEvaluationFact direct=counts(root,Settings.defaults(),3,3,0,0,1);
            check(direct.outcomes.contains(RuleEvaluationFact.Outcome.SUSPECTED),"mapping failure cannot erase entity risk");
            EngineScopeTest.write(root,"Api.java",PREFIX+ENTITY+ROUTES+"@RestController class External {@PostMapping(\"/unknown\") void d(@RequestBody Unknown value){}} class Helper {void ignored(@RequestBody Input i){}}");
            counts(root,Settings.defaults(),5,3,2,0,1);
            EngineScopeTest.write(root,"Api.java",PREFIX+ENTITY+"interface Contract {@PostMapping(\"/inherited\") void accept(@RequestBody Account a);} @RestController class Impl implements Contract {public void accept(Account a){}}");
            counts(root,Settings.defaults(),1,1,0,0,1);
            EngineScopeTest.write(root,"Api.java",PREFIX+ENTITY+ROUTES+"class Outer { class Inner {void use(@RequestBody Input i){}} }");
            counts(root,Settings.defaults(),null,3,0,0,1);
            EngineScopeTest.write(root,"Api.java",PREFIX+ENTITY+ROUTES);
            EngineScopeTest.write(root,"jaa.yml","security:\n  disabledRules: [API_MASS_ASSIGNMENT]\n");
            counts(root,Settings.load(root,Collections.emptyMap()),3,0,0,3,0);
            Files.delete(root.resolve("jaa.yml"));
            EngineScopeTest.write(root,"Api.java",PREFIX+"class Empty {}");
            check(counts(root,Settings.defaults(),0,0,0,0,0).outcomes.contains(RuleEvaluationFact.Outcome.NOT_APPLICABLE),"empty independent scope");
            System.out.println("Request body rule scope checks: "+checks+" passed");
        }finally{try(java.util.stream.Stream<Path> walk=Files.walk(root)){for(Path p:walk.sorted(Comparator.reverseOrder()).toArray(Path[]::new))Files.deleteIfExists(p);}}
    }
}
