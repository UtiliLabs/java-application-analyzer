package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.config.Settings;
import io.javaapplicationanalyzer.model.*;
import java.nio.file.*;
import java.util.*;

public final class ExcessResponseRuleScopeTest {
    private static int checks;
    private static final String PREFIX="import org.springframework.web.bind.annotation.*; ";
    private static void check(boolean ok,String message){if(!ok)throw new AssertionError(message);checks++;}
    private static RuleEvaluationFact counts(Path root,Settings settings,Integer expected,int evaluated,int unresolved,int disabled,int findings)throws Exception{
        RuleEvaluationFact result=EngineScopeTest.rule(EngineScopeTest.run(root,settings),ResponseRuleCoverage.EXCESS_RULE);
        check(Objects.equals(result.expectedSites,expected),"expected "+expected+" actual "+result.expectedSites);
        check(result.evaluatedSites==evaluated,"evaluated "+result.evaluatedSites+" expected "+evaluated);
        check(result.unresolvedSites==unresolved,"unresolved "+result.unresolvedSites+" expected "+unresolved);
        check(result.disabledSites==disabled,"disabled "+result.disabledSites);
        check(result.findingIds.size()==findings,"findings "+result.findingIds.size());
        check(result.knownSites==evaluated+unresolved+disabled,"known site partition");
        check(result.coverage==(!settings.enabled(ResponseRuleCoverage.EXCESS_RULE)?RuleEvaluationFact.Coverage.DISABLED:expected!=null&&unresolved==0?RuleEvaluationFact.Coverage.COMPLETE:RuleEvaluationFact.Coverage.INCOMPLETE),"coverage "+result.coverage);
        return result;
    }
    public static void main(String[] args)throws Exception{
        Path root=Files.createTempDirectory("jaa-excess-rule-");
        try{
            String direct="@RestController class Api {@GetMapping(\"/credit\") String a(@RequestParam String creditScore){return creditScore;} @GetMapping(\"/contact\") String b(@RequestParam String email){return email;} @GetMapping(\"/fixed\") String c(@RequestParam String creditScore){return \"fixed\";}}";
            EngineScopeTest.write(root,"Api.java",PREFIX+direct);
            counts(root,Settings.defaults(),3,3,0,0,1);
            EngineScopeTest.write(root,"Api.java",PREFIX+"@RestController class Api {@GetMapping(\"/mixed\") String a(@RequestParam String creditScore,@RequestParam boolean flag){if(flag)return creditScore;return System.getProperty(creditScore);}} ");
            counts(root,Settings.defaults(),1,0,1,0,1);
            EngineScopeTest.write(root,"Api.java",PREFIX+"class Dto {public String medicalHistory;public String value;} @RestController class Api {@GetMapping(\"/declared\") Dto a(){return new Dto();} @GetMapping(\"/unknown\") String b(@RequestParam String value){return value;}} ");
            counts(root,Settings.defaults(),2,0,2,0,1);
            EngineScopeTest.write(root,"Api.java",PREFIX+"@RestController class Api {@GetMapping(\"/finally\") String a(@RequestParam String creditScore){try{return creditScore;}finally{return \"fixed\";}}} ");
            counts(root,Settings.defaults(),1,1,0,0,0);
            EngineScopeTest.write(root,"Api.java",PREFIX+"interface Contract {@GetMapping(\"/inherited\") String a(@RequestParam String creditScore);} @RestController class Api implements Contract {public String a(String creditScore){return creditScore;}} ");
            counts(root,Settings.defaults(),null,0,1,0,1);
            EngineScopeTest.write(root,"Api.java",PREFIX+direct);
            EngineScopeTest.write(root,"jaa.yml","security:\n  disabledRules: [API_EXCESS_DATA]\n");
            counts(root,Settings.load(root,Collections.emptyMap()),3,0,0,3,0);
            Files.delete(root.resolve("jaa.yml"));
            EngineScopeTest.write(root,"Api.java","class Empty {}");
            counts(root,Settings.defaults(),0,0,0,0,0);
            System.out.println("Excess response rule scope checks: "+checks+" passed");
        }finally{try(java.util.stream.Stream<Path> walk=Files.walk(root)){for(Path p:walk.sorted(Comparator.reverseOrder()).toArray(Path[]::new))Files.deleteIfExists(p);}}
    }
}
