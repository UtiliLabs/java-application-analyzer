package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.config.Settings;
import io.javaapplicationanalyzer.model.*;
import java.nio.file.*;
import java.util.*;

public final class HtmlReturnRuleScopeTest {
    private static int checks;
    private static final String PREFIX="import org.springframework.web.bind.annotation.*; ";
    private static void check(boolean ok,String message){if(!ok)throw new AssertionError(message);checks++;}
    private static RuleEvaluationFact counts(Path root,Settings settings,Integer expected,int evaluated,int unresolved,int disabled,int findings)throws Exception{
        RuleEvaluationFact result=EngineScopeTest.rule(EngineScopeTest.run(root,settings),ResponseRuleCoverage.HTML_RULE);
        check(Objects.equals(result.expectedSites,expected),"expected "+expected+" actual "+result.expectedSites);
        check(result.evaluatedSites==evaluated,"evaluated "+result.evaluatedSites+" expected "+evaluated);
        check(result.unresolvedSites==unresolved,"unresolved "+result.unresolvedSites+" expected "+unresolved);
        check(result.disabledSites==disabled,"disabled "+result.disabledSites);
        check(result.findingIds.size()==findings,"findings "+result.findingIds.size());
        check(result.knownSites==evaluated+unresolved+disabled,"known site partition");
        check(result.coverage==(!settings.enabled(ResponseRuleCoverage.HTML_RULE)?RuleEvaluationFact.Coverage.DISABLED:expected!=null&&unresolved==0?RuleEvaluationFact.Coverage.COMPLETE:RuleEvaluationFact.Coverage.INCOMPLETE),"coverage "+result.coverage);
        return result;
    }
    public static void main(String[] args)throws Exception{
        Path root=Files.createTempDirectory("jaa-html-rule-");
        try{
            String direct="@RestController class Api {@GetMapping(value=\"/html\",produces=\"text/html\") String a(@RequestParam String input){return input;} @GetMapping(value=\"/fixed\",produces=\"text/html\") String b(@RequestParam String input){return \"fixed\";} @GetMapping(value=\"/json\",produces=\"application/json\") String c(@RequestParam String input){return input;}}";
            EngineScopeTest.write(root,"Api.java",PREFIX+direct);
            counts(root,Settings.defaults(),3,3,0,0,1);
            EngineScopeTest.write(root,"Api.java",PREFIX+"@RestController class Api {@GetMapping(value=\"/mixed\",produces=\"text/html\") String a(@RequestParam String input,@RequestParam boolean flag){if(flag)return input;return unknown(input);} String unknown(String input){return System.getProperty(input);}} ");
            counts(root,Settings.defaults(),2,1,1,0,1);
            EngineScopeTest.write(root,"Api.java",PREFIX+"@RestController class Api {@GetMapping(\"/unknownMedia\") String a(@RequestParam String input){return input;} @GetMapping(value=\"/fixed\",produces=\"text/html\") String b(){return \"fixed\";}} ");
            counts(root,Settings.defaults(),2,1,1,0,0);
            // 빈 원천과 미해결 명시 바인딩은 서로 다른 상태이다.
            EngineScopeTest.write(root,"Api.java",PREFIX+"@RestController class Api {@GetMapping(value=\"/fixed\",produces=\"text/html\") String b(){return \"fixed\";}} ");
            counts(root,Settings.defaults(),1,1,0,0,0);
            EngineScopeTest.write(root,"Api.java",PREFIX+"@RestController class Api {@GetMapping(value=\"/conflict\",produces=\"text/html\") String b(@RequestParam(name=\"a\",value=\"b\") String input){return \"fixed\";}} ");
            counts(root,Settings.defaults(),1,0,1,0,0);
            EngineScopeTest.write(root,"Api.java",PREFIX+"@RestController class Api {@GetMapping(value=\"/model\",produces=\"text/html\") String b(@ModelAttribute String input){return \"fixed\";}} ");
            counts(root,Settings.defaults(),1,0,1,0,0);
            EngineScopeTest.write(root,"Api.java",PREFIX+"@RestController class Api {@GetMapping(value=\"/dead\",produces=\"text/html\") String a(@RequestParam String input){if(false)return input;return \"fixed\";}} ");
            counts(root,Settings.defaults(),2,2,0,0,0);
            EngineScopeTest.write(root,"Api.java",PREFIX+"@RestController class Api {@GetMapping(value=\"/replace\",produces=\"text/html\") String a(@RequestParam String input){try{return input;}finally{return \"fixed\";}}} ");
            counts(root,Settings.defaults(),2,2,0,0,0);
            EngineScopeTest.write(root,"Api.java",PREFIX+"@RestController class Api {@GetMapping(value=\"/uncertain\",produces=\"text/html\") String a(@RequestParam String input){unknown();if(false)return input;return \"fixed\";}} ");
            counts(root,Settings.defaults(),2,1,1,0,0);
            EngineScopeTest.write(root,"Api.java",PREFIX+"interface Contract {@GetMapping(value=\"/inherited\",produces=\"text/html\") String a(@RequestParam String input);} @RestController class Api implements Contract {public String a(String input){return input;}} ");
            counts(root,Settings.defaults(),null,0,1,0,1);
            EngineScopeTest.write(root,"Api.java",PREFIX+direct);
            EngineScopeTest.write(root,"jaa.yml","security:\n  disabledRules: [XSS_HTML_RETURN]\n");
            counts(root,Settings.load(root,Collections.emptyMap()),3,0,0,3,0);
            Files.delete(root.resolve("jaa.yml"));
            EngineScopeTest.write(root,"Api.java","class Empty {}");
            counts(root,Settings.defaults(),0,0,0,0,0);
            System.out.println("HTML return rule scope checks: "+checks+" passed");
        }finally{try(java.util.stream.Stream<Path> walk=Files.walk(root)){for(Path p:walk.sorted(Comparator.reverseOrder()).toArray(Path[]::new))Files.deleteIfExists(p);}}
    }
}
