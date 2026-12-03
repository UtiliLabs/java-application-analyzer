package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.config.Settings;
import io.javaapplicationanalyzer.model.*;
import java.nio.file.*;
import java.util.*;

/** Independent expectations from the written fixture; findings are not the denominator. */
public final class SinkRuleScopeTest {
    private static int checks;
    private static void check(boolean value,String message){if(!value)throw new AssertionError(message);checks++;}
    private static void counts(AnalysisSnapshot snap,String rule,Integer expected,int evaluated,int unresolved,int disabled,int findings){
        RuleEvaluationFact f=EngineScopeTest.rule(snap,rule);
        String msg=rule+" actual="+f.expectedSites+"/"+f.evaluatedSites+"/"+f.unresolvedSites+"/"+f.disabledSites+"/"+f.findingIds.size()+"/"+f.coverage;
        check(Objects.equals(expected,f.expectedSites),msg+" expected denominator "+expected);
        check(f.evaluatedSites==evaluated&&f.unresolvedSites==unresolved&&f.disabledSites==disabled,msg+" expected states "+evaluated+"/"+unresolved+"/"+disabled);
        check(f.knownSites==evaluated+unresolved+disabled,msg+" known");
        check(f.findingIds.size()==findings,msg+" expected findings "+findings);
        check(f.coverage==(disabled>0?RuleEvaluationFact.Coverage.DISABLED:expected!=null&&unresolved==0?RuleEvaluationFact.Coverage.COMPLETE:RuleEvaluationFact.Coverage.INCOMPLETE),msg+" coverage");
    }
    private static final String IMPORTS="import org.springframework.web.bind.annotation.*;import org.slf4j.Logger;import java.nio.file.*;import org.springframework.kafka.core.KafkaTemplate;import org.springframework.cache.Cache;import org.springframework.web.client.RestTemplate;";
    public static void main(String[] args)throws Exception{
        Path root=Files.createTempDirectory("jaa-sink-rule-");
        try{
            String fixture=IMPORTS+"@RestController class Api{Logger log;KafkaTemplate<String,String> kafka;Cache cache;RestTemplate http;"
                +"@GetMapping(\"/sink\") void sink(@RequestParam String phoneNo,@RequestParam String path,@RequestParam String url,@RequestParam String command)throws Exception{"
                +"log.info(\"value {}\",phoneNo);log.info(\"fixed\");Runtime.getRuntime().exec(command);Files.writeString(Paths.get(path),phoneNo);kafka.send(\"topic\",phoneNo);cache.put(\"key\",phoneNo);http.postForObject(url,phoneNo,String.class);}}";
            EngineScopeTest.write(root,"Api.java",fixture);
            AnalysisSnapshot snap=EngineScopeTest.run(root,Settings.defaults());
            counts(snap,"PRIVACY_LOG",2,2,0,0,1);
            for(String rule:Arrays.asList("COMMAND_INPUT","PATH_INPUT","PRIVACY_FILE","PRIVACY_MESSAGE","PRIVACY_CACHE","SSRF_DESTINATION","PRIVACY_TRANSFER"))counts(snap,rule,1,1,0,0,1);
            EngineScopeTest.write(root,"Api.java",IMPORTS+"@RestController class Api{Logger log;String unknown;@GetMapping(\"/known\") void k(@RequestParam String phoneNo){log.info(phoneNo);} @GetMapping(\"/unknown\") void u(@RequestParam String phoneNo){log.info(unknown);} void never(){log.info(\"fixed\");}}");
            counts(EngineScopeTest.run(root,Settings.defaults()),"PRIVACY_LOG",3,1,2,0,1);
            EngineScopeTest.write(root,"Api.java",IMPORTS+"@RestController class Api{Logger log;@GetMapping(\"/a\") void a(@RequestParam String phoneNo){use(phoneNo);}@GetMapping(\"/b\") void b(@RequestParam String phoneNo){use(\"fixed\");}void use(String s){log.info(s);}}");
            counts(EngineScopeTest.run(root,Settings.defaults()),"PRIVACY_LOG",1,0,1,0,1);
            EngineScopeTest.write(root,"Api.java",IMPORTS+"@RestController class Api{Logger log;@GetMapping(\"/dead\") void a(@RequestParam String phoneNo){if(false)log.info(phoneNo);}}");
            counts(EngineScopeTest.run(root,Settings.defaults()),"PRIVACY_LOG",1,1,0,0,0);
            EngineScopeTest.write(root,"Api.java",IMPORTS+"@RestController class Api{Logger log;@GetMapping(\"/opaque\") void a(@RequestParam String phoneNo){unknown();if(false)log.info(phoneNo);}}");
            counts(EngineScopeTest.run(root,Settings.defaults()),"PRIVACY_LOG",1,0,1,0,0);
            EngineScopeTest.write(root,"Api.java",IMPORTS+"class Api{Logger log;{log.info(\"fixed\");}} ");
            counts(EngineScopeTest.run(root,Settings.defaults()),"PRIVACY_LOG",null,0,0,0,0);
            EngineScopeTest.write(root,"Api.java",IMPORTS+"class Api{Object log;void f(){log.info(\"fixed\");}}");
            counts(EngineScopeTest.run(root,Settings.defaults()),"PRIVACY_LOG",null,0,0,0,0);
            EngineScopeTest.write(root,"Api.java",IMPORTS+"@RestController class Api{Logger log;@GetMapping(\"/x\") void a(@RequestParam String phoneNo){log.info(phoneNo);}} ");
            EngineScopeTest.write(root,"jaa.yml","security:\n  disabledRules: [PRIVACY_LOG]\n");
            counts(EngineScopeTest.run(root,Settings.load(root,Collections.emptyMap())),"PRIVACY_LOG",1,0,0,1,0);
            Files.delete(root.resolve("jaa.yml"));
            EngineScopeTest.write(root,"Api.java","class Empty{} ");snap=EngineScopeTest.run(root,Settings.defaults());
            for(String rule:SinkRuleCoverage.RULES)counts(snap,rule,0,0,0,0,0);
            System.out.println("Sink rule scope checks: "+checks+" passed");
        }finally{try(java.util.stream.Stream<Path> paths=Files.walk(root)){for(Path p:paths.sorted(Comparator.reverseOrder()).toArray(Path[]::new))Files.deleteIfExists(p);}}
    }
}
